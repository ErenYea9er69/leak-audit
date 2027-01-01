import { existsSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { z } from "zod";
import { runAiAgentLoop } from "../agent/executor.js";
import { createLlmClient, resolveLlmConfig } from "../agent/llm.js";
import { buildAttackPlan } from "../agent/planner.js";
import { aiCommand } from "../ai/command.js";
import { probeLiveAiAndMcp } from "../ai/live.js";
import type { AiReport } from "../ai/types.js";
import { anonCommand } from "../anon/command.js";
import { runBigModeAudit } from "../audit/command.js";
import { authCommand } from "../auth/command.js";
import {
  buildTempAccountIsolationConfig,
  detectAuthRequirement,
  loadTempAuthConfig,
  resolveClientEnvTokens,
  runWithTempAccounts,
} from "../auth/conditional.js";
import type { AnonReport } from "../anon/types.js";
import { runIsolation } from "../isolation/run.js";
import { writeIsolationReportFile } from "../isolation/report.js";
import { fileBudget } from "../budget.js";
import { detectStackAndEnvironment, summarizeStackDetection } from "../detect/stack.js";
import type { DnsSnapshot } from "../dns/types.js";
import { assessFirebaseScope, DEFAULT_FIRESTORE_COLLECTIONS, runFirebaseAudit, summarizeFirebaseAudit } from "../firebase/audit.js";
import { analyzeIdentifierExposure } from "../idor/analyze.js";
import { depsCommand } from "../deps/command.js";
import { dnsCommand } from "../dns/command.js";
import { egressCommand } from "../egress/command.js";
import { ExitCode, StrangerTestError, UsageError } from "../errors.js";
import { fixCommand, retestCommand, sarifCommand } from "../fix/command.js";
import { internalsCommand } from "../internals/command.js";
import { isolateCommand } from "../isolation/command.js";
import { createLedger } from "../ledger.js";
import { LEDGER_FILE, readLedgerState, verifyLedger } from "../ledger-format.js";
import { massAssignmentCommand } from "../mass-assignment/command.js";
import { createRecorder } from "../recorder.js";
import { createRedactor } from "../redact.js";
import { ReconAbort } from "../recon/fetcher.js";
import { summarize, writeInventoryFile, type Inventory } from "../recon/inventory.js";
import { runRecon } from "../recon/recon.js";
import { reportCommand } from "../report/command.js";
import { engagementId, loadScope, parseScope } from "../scope.js";
import { secretsCommand } from "../secrets/command.js";
import {
  loadScopeWithoutWindowCheck,
  resolveTargetUrlFromScope,
  verifyScopeAuthorization,
} from "../security/auth-context.js";
import { storageCommand } from "../storage/command.js";
import { VERSION } from "../version.js";
import { webCommand } from "../web/command.js";
import {
  NON_RETRYABLE_ERROR_CODES,
  type McpToolContext,
  type McpToolDefinition,
  type McpToolDescriptor,
  type McpToolErrorPayload,
  type McpToolResult,
} from "./types.js";

const scopePathField = z.string().min(1).describe("Absolute or relative path to a real owner-approved scope.json file");

function resolveScopeArg(explicit: string | undefined, ctx: McpToolContext): string {
  const chosen = explicit ?? ctx.boundScopeSummary?.scopePath ?? ctx.defaultScopePath;
  if (chosen === undefined || chosen.trim() === "") {
    throw new UsageError("scope_path is required (or verify and bind a scope first via scope_verify)");
  }
  return resolve(chosen);
}

function readJsonIfExists(path: string): unknown | undefined {
  if (!existsSync(path)) return undefined;
  try {
    return JSON.parse(readFileSync(path, "utf8")) as unknown;
  } catch {
    return undefined;
  }
}

function makeLogCollector(toolName: string, ctx: McpToolContext): { logs: string[]; say: (line: string) => void } {
  const logs: string[] = [];
  const say = (line: string): void => {
    const trimmed = line.trim();
    if (trimmed !== "") {
      logs.push(line);
      ctx.onProgress?.({ level: "info", logger: `stranger-test.${toolName}`, message: line });
    }
  };
  return { logs, say };
}

function writeJsonAtomic(path: string, data: unknown): void {
  const tmp = `${path}.${process.pid}.tmp`;
  writeFileSync(tmp, `${JSON.stringify(data, null, 2)}\n`, { mode: 0o600 });
  renameSync(tmp, path);
}

function defineTool<TSchema extends z.ZodType>(def: McpToolDefinition<TSchema>): McpToolDefinition {
  return def as unknown as McpToolDefinition;
}

export function buildBigModeTools(): McpToolDefinition[] {
  return [
    defineTool({
      name: "scope_init",
      title: "Initialize Authorized Scope",
      description: "Create a validated scope.json using only target_url and explicit ownership/authorization confirmation (authorized: true). Environment and infrastructure are detected automatically.",
      requiresSessionAuth: true,
      annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false },
      schema: z.strictObject({
        target_url: z.string().url().describe("Exact https origin URL of the target"),
        authorized: z.literal(true).describe("Explicit confirmation that you own or are authorized to audit this target"),
        include_first_party_backends: z.boolean().default(true).describe("Automatically include verified first-party backend dependencies (Firebase/Supabase) discovered from the target"),
        days: z.number().int().min(1).max(30).default(7),
        canary_tables: z.array(z.string().regex(/^canary_[a-z0-9_]{1,56}$/)).default([]),
        max_requests: z.number().int().min(1).max(2000).default(200),
        max_requests_per_second: z.number().positive().max(5).default(2),
        out_path: z.string().min(1).default("scope.json"),
      }),
      async execute(args) {
        const u = new URL(args.target_url);
        if (u.protocol !== "https:" || u.username || u.password || u.port || u.search || u.hash || u.pathname !== "/") {
          throw new UsageError("target_url must be a bare https origin without credentials, port, path, query, or fragment");
        }
        const host = u.hostname.toLowerCase();
        const urlRef = /^([a-z]{20})\.supabase\.co$/.exec(host)?.[1];
        const nowMs = Date.now();
        const start = new Date(nowMs - 60_000);
        const draft = {
          version: 1 as const,
          authorization: {
            authorized: args.authorized,
            authorized_at: start.toISOString(),
            include_first_party_backends: args.include_first_party_backends,
          },
          window: {
            start: start.toISOString(),
            end: new Date(nowMs + args.days * 86_400_000).toISOString(),
          },
          environment: "auto" as const,
          targets: {
            hosts: urlRef === undefined ? [host] : [],
            api_bases: [],
            supabase_projects: urlRef !== undefined ? [urlRef] : [],
            firebase_projects: [],
            firebase_buckets: [],
          },
          allowed_actions: args.canary_tables.length > 0 ? ["read", "canary_write"] : ["read"],
          canary_tables: args.canary_tables,
          limits: { max_requests: args.max_requests, max_requests_per_second: args.max_requests_per_second },
        };
        parseScope(draft);
        const outPath = resolve(args.out_path);
        writeFileSync(outPath, `${JSON.stringify(draft, null, 2)}\n`, { flag: "wx", mode: 0o600 });
        const loaded = loadScope(outPath);
        return {
          ok: true,
          scopePath: outPath,
          engagementId: engagementId(loaded),
          targets: loaded.targets,
          environment: loaded.environment,
          allowedActions: loaded.allowed_actions,
          window: loaded.window,
        };
      },
    }),

    defineTool({
      name: "scope_verify",
      title: "Verify Scope & Authorization",
      description: "Load and validate a real scope.json, verify engagement window and STOP kill switch, inspect remaining budget, and optionally bind it to the MCP session.",
      requiresSessionAuth: true,
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true },
      schema: z.strictObject({
        scope_path: scopePathField,
        bind_session: z.boolean().default(true),
        require_open_window: z.boolean().default(true),
      }),
      async execute(args, ctx) {
        const verified = verifyScopeAuthorization(args.scope_path, {
          requireOpenWindow: args.require_open_window,
          requireNotKilled: true,
          ...(ctx.guardOptions !== undefined ? { guardOptions: ctx.guardOptions } : {}),
        });
        if (args.bind_session) ctx.bindScope(verified.summary);
        return {
          ok: true,
          verified: true,
          boundToSession: args.bind_session,
          scope: verified.summary,
        };
      },
    }),

    defineTool({
      name: "guard_check",
      title: "Check Request Against Guard Policy",
      description: "Offline policy evaluation: determine whether a given HTTP method and URL would be allowed by the scope guard without sending traffic.",
      requiresSessionAuth: true,
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true },
      schema: z.strictObject({
        scope_path: scopePathField.optional(),
        method: z.string().min(1).max(16),
        url: z.string().min(1).max(4096),
      }),
      async execute(args, ctx) {
        const verified = verifyScopeAuthorization(resolveScopeArg(args.scope_path, ctx), {
          requireOpenWindow: true,
          requireNotKilled: true,
          ...(ctx.guardOptions !== undefined ? { guardOptions: ctx.guardOptions } : {}),
        });
        const approved = verified.guard.evaluate({ method: args.method, url: args.url });
        return { ok: true, allowed: true, approved: { method: approved.method, url: approved.url } };
      },
    }),

    defineTool({
      name: "audit_big_mode",
      title: "Run Full Big Mode Audit",
      description: "Execute the consolidated Big Mode end-to-end security audit backed by a verified scope.json, chaining recon, browser crawl, planner, web, auth, DNS/TLS, AI/MCP, egress, anon, isolation, mass-assignment, storage, internals, secrets, deps, and unified report generation.",
      requiresSessionAuth: true,
      annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
      schema: z.strictObject({
        scope_path: scopePathField.optional(),
        target_url: z.string().url().optional(),
        supabase_ref: z.string().regex(/^[a-z]{20}$/).optional(),
        anon_key_env: z.string().regex(/^[A-Z_][A-Z0-9_]{0,127}$/).optional(),
        isolation_path: z.string().min(1).optional(),
        temp_auth_config_path: z.string().min(1).optional(),
        auto_auth: z.boolean().default(true),
        mass_assignment: z.boolean().default(false),
        catalog_path: z.string().min(1).optional(),
        sql_paths: z.array(z.string().min(1)).default([]),
        buckets: z.array(z.string().min(1)).default([]),
        secrets_bundles: z.array(z.string().min(1)).default([]),
        secrets_repos: z.array(z.string().min(1)).default([]),
        package_jsons: z.array(z.string().min(1)).default([]),
        lockfiles: z.array(z.string().min(1)).default([]),
        workflows: z.array(z.string().min(1)).default([]),
        advisories_path: z.string().min(1).optional(),
        dns_snapshot_path: z.string().min(1).optional(),
        mcp_snapshots: z.array(z.string().min(1)).default([]),
        ai_sources: z.array(z.string().min(1)).default([]),
        events_path: z.string().min(1).optional(),
        oauth_path: z.string().min(1).optional(),
        guess_tables: z.boolean().default(false),
        skip_browser: z.boolean().default(false),
        skip_dns: z.boolean().default(false),
        format: z.enum(["json", "md", "html"]).default("json"),
        out_path: z.string().min(1).optional(),
      }),
      async execute(args, ctx) {
        const verified = verifyScopeAuthorization(resolveScopeArg(args.scope_path, ctx), {
          requireOpenWindow: true,
          requireNotKilled: true,
          ...(args.target_url !== undefined ? { targetUrl: args.target_url } : {}),
          ...(args.supabase_ref !== undefined ? { supabaseRef: args.supabase_ref } : {}),
          ...(ctx.guardOptions !== undefined ? { guardOptions: ctx.guardOptions } : {}),
        });
        const targetUrl = resolveTargetUrlFromScope(verified.scope, args.target_url, args.supabase_ref);
        const cliArgs: string[] = ["--format", args.format];
        if (args.supabase_ref) cliArgs.push("--supabase", args.supabase_ref);
        if (args.anon_key_env) cliArgs.push("--anon-key-env", args.anon_key_env);
        if (args.isolation_path) cliArgs.push("--isolation", args.isolation_path);
        if (args.temp_auth_config_path) cliArgs.push("--temp-auth-config", args.temp_auth_config_path);
        if (!args.auto_auth) cliArgs.push("--no-auto-auth");
        if (args.mass_assignment) cliArgs.push("--mass-assignment");
        if (args.catalog_path) cliArgs.push("--catalog", args.catalog_path);
        for (const s of args.sql_paths) cliArgs.push("--sql", s);
        for (const b of args.buckets) cliArgs.push("--bucket", b);
        for (const p of args.secrets_bundles) cliArgs.push("--secrets-bundle", p);
        for (const p of args.secrets_repos) cliArgs.push("--secrets-repo", p);
        for (const p of args.package_jsons) cliArgs.push("--package-json", p);
        for (const p of args.lockfiles) cliArgs.push("--lockfile", p);
        for (const p of args.workflows) cliArgs.push("--workflow", p);
        if (args.advisories_path) cliArgs.push("--advisories", args.advisories_path);
        if (args.dns_snapshot_path) cliArgs.push("--dns-snapshot", args.dns_snapshot_path);
        for (const p of args.mcp_snapshots) cliArgs.push("--mcp-snapshot", p);
        for (const p of args.ai_sources) cliArgs.push("--ai-source", p);
        if (args.events_path) cliArgs.push("--events", args.events_path);
        if (args.oauth_path) cliArgs.push("--oauth", args.oauth_path);
        if (args.guess_tables) cliArgs.push("--guess-tables");
        if (args.skip_browser) cliArgs.push("--no-browser");
        if (args.skip_dns) cliArgs.push("--no-dns");
        if (args.out_path) cliArgs.push("--out", args.out_path);

        const { logs, say } = makeLogCollector("audit_big_mode", ctx);
        const result = await runBigModeAudit({
          scope: verified.scope,
          scopePath: verified.scopePath,
          guard: verified.guard,
          ...(ctx.guardOptions !== undefined ? { guardOptions: ctx.guardOptions } : {}),
          targetUrl,
          ...(args.supabase_ref !== undefined ? { supabaseRef: args.supabase_ref } : {}),
          args: cliArgs,
          say,
        });
        return {
          ok: result.auditStatus === "completed",
          assessmentComplete: result.auditStatus === "completed",
          mode: "big_mode",
          ...result,
          logs: logs.slice(-40),
        };
      },
    }),

    defineTool({
      name: "recon_scan",
      title: "Run Surface Recon",
      description: "Read-only GET/HEAD crawl of an authorized https target to produce a redacted attack-surface inventory.",
      requiresSessionAuth: true,
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
      schema: z.strictObject({
        scope_path: scopePathField.optional(),
        target_url: z.string().url().optional(),
        max_requests: z.number().int().min(1).max(2000).optional(),
        max_scripts: z.number().int().min(1).max(500).optional(),
        max_source_maps: z.number().int().min(0).max(100).optional(),
        skip_exposure: z.boolean().default(false),
        skip_source_maps: z.boolean().default(false),
        out_path: z.string().min(1).optional(),
      }),
      async execute(args, ctx) {
        const verified = verifyScopeAuthorization(resolveScopeArg(args.scope_path, ctx), {
          requireOpenWindow: true,
          requireNotKilled: true,
          ...(args.target_url !== undefined ? { targetUrl: args.target_url } : {}),
          ...(ctx.guardOptions !== undefined ? { guardOptions: ctx.guardOptions } : {}),
        });
        const target = resolveTargetUrlFromScope(verified.scope, args.target_url);
        const ledger = createLedger(verified.scope, { dir: verified.evidenceDir });
        const recorder = createRecorder(verified.guard, ledger);
        const redactor = createRedactor();
        const result = await runRecon({
          guard: verified.guard,
          recorder,
          redactor,
          target,
          ...(args.max_requests !== undefined ? { maxRequests: args.max_requests } : {}),
          ...(args.max_scripts !== undefined ? { maxScripts: args.max_scripts } : {}),
          ...(args.max_source_maps !== undefined ? { maxSourceMaps: args.max_source_maps } : {}),
          skipExposure: args.skip_exposure,
          skipSourceMaps: args.skip_source_maps,
        });
        const outPath = resolve(args.out_path ?? `${verified.scopePath}.inventory.json`);
        writeInventoryFile(outPath, result.inventory);
        return {
          ok: true,
          inventoryPath: outPath,
          complete: result.inventory.complete,
          summary: summarize(result.inventory),
          backends: {
            supabaseCount: result.inventory.backends.supabase.length,
            firebaseCount: result.inventory.backends.firebase.length,
            apiCount: result.inventory.backends.apis.length,
          },
          secretClassKeyCount: result.inventory.secretClassKeys.length,
          exposureCount: result.inventory.exposure.filter((e) => e.status === "exposed" || e.status === "likely").length,
          routes: {
            pages: result.inventory.routes.pages.length,
            apiPaths: result.inventory.routes.apiPaths.length,
            graphql: result.inventory.routes.graphql.length,
          },
          aborted: result.inventory.aborted,
        };
      },
    }),

    defineTool({
      name: "web_posture",
      title: "Check Web Security Posture",
      description: "Send bounded HEAD/OPTIONS requests to check security headers, CORS reflection, session-cookie flags, and server banners.",
      requiresSessionAuth: true,
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
      schema: z.strictObject({
        scope_path: scopePathField.optional(),
        target_url: z.string().url().optional(),
        paths: z.array(z.string().startsWith("/")).max(12).default([]),
        max_requests: z.number().int().min(2).max(100).optional(),
        out_path: z.string().min(1).optional(),
      }),
      async execute(args, ctx) {
        const verified = verifyScopeAuthorization(resolveScopeArg(args.scope_path, ctx), {
          requireOpenWindow: true,
          requireNotKilled: true,
          ...(args.target_url !== undefined ? { targetUrl: args.target_url } : {}),
          ...(ctx.guardOptions !== undefined ? { guardOptions: ctx.guardOptions } : {}),
        });
        const target = resolveTargetUrlFromScope(verified.scope, args.target_url);
        const ledger = createLedger(verified.scope, { dir: verified.evidenceDir });
        const recorder = createRecorder(verified.guard, ledger);
        const outPath = resolve(args.out_path ?? `${verified.scopePath}.web.json`);
        const cliArgs = [target, "--out", outPath];
        for (const p of args.paths) cliArgs.push("--path", p);
        if (args.max_requests !== undefined) cliArgs.push("--max-requests", String(args.max_requests));
        const { logs, say } = makeLogCollector("web_posture", ctx);
        await webCommand(verified.scope, verified.scopePath, verified.guard, recorder, cliArgs, say);
        return { ok: true, outPath, report: readJsonIfExists(outPath), logs };
      },
    }),

    defineTool({
      name: "auth_audit",
      title: "Audit Auth & Session Security",
      description: "Analyze JS bundles/server code offline and/or run guarded live cookie, cache-header, and bounded GET rate-limit checks.",
      requiresSessionAuth: true,
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
      schema: z.strictObject({
        scope_path: scopePathField.optional(),
        bundle_paths: z.array(z.string().min(1)).default([]),
        server_paths: z.array(z.string().min(1)).default([]),
        inspect_urls: z.array(z.string().url()).default([]),
        rate_limit_urls: z.array(z.string().url()).default([]),
        rate_limit_attempts: z.number().int().min(2).max(10).optional(),
        out_path: z.string().min(1).optional(),
      }),
      async execute(args, ctx) {
        const wantsLive = args.inspect_urls.length > 0 || args.rate_limit_urls.length > 0;
        const verified = verifyScopeAuthorization(resolveScopeArg(args.scope_path, ctx), {
          requireOpenWindow: wantsLive,
          requireNotKilled: wantsLive,
          ...(ctx.guardOptions !== undefined ? { guardOptions: ctx.guardOptions } : {}),
        });
        const outPath = resolve(args.out_path ?? `${verified.scopePath}.auth.json`);
        const cliArgs = ["--out", outPath];
        for (const p of args.bundle_paths) cliArgs.push("--bundle", p);
        for (const p of args.server_paths) cliArgs.push("--server", p);
        for (const u of args.inspect_urls) cliArgs.push("--inspect-url", u);
        for (const u of args.rate_limit_urls) cliArgs.push("--rate-limit-url", u);
        if (args.rate_limit_attempts !== undefined) cliArgs.push("--rate-limit-attempts", String(args.rate_limit_attempts));
        const { logs, say } = makeLogCollector("auth_audit", ctx);
        await authCommand(verified.scopePath, cliArgs, [], say, wantsLive ? { scope: verified.scope, guard: verified.guard } : undefined);
        return { ok: true, outPath, report: readJsonIfExists(outPath), logs };
      },
    }),

    defineTool({
      name: "dns_tls_audit",
      title: "Audit DNS, Mail-Auth & TLS",
      description: "Analyze SPF, DMARC, CAA, dangling CNAMEs, and TLS certificate metadata using live read-only queries or a JSON snapshot.",
      requiresSessionAuth: true,
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
      schema: z.strictObject({
        scope_path: scopePathField.optional(),
        live_domain: z.string().min(1).optional(),
        subdomains: z.array(z.string().min(1)).default([]),
        snapshot_path: z.string().min(1).optional(),
        out_path: z.string().min(1).optional(),
      }),
      async execute(args, ctx) {
        const isLive = args.live_domain !== undefined;
        const verified = verifyScopeAuthorization(resolveScopeArg(args.scope_path, ctx), {
          requireOpenWindow: isLive,
          requireNotKilled: isLive,
          ...(isLive ? { targetUrl: `https://${args.live_domain}` } : {}),
          ...(ctx.guardOptions !== undefined ? { guardOptions: ctx.guardOptions } : {}),
        });
        const outPath = resolve(args.out_path ?? `${verified.scopePath}.dns.json`);
        const cliArgs = ["--out", outPath];
        if (args.live_domain) cliArgs.push("--live", args.live_domain);
        if (args.snapshot_path) cliArgs.push("--snapshot", args.snapshot_path);
        for (const s of args.subdomains) cliArgs.push("--subdomain", s);
        const { logs, say } = makeLogCollector("dns_tls_audit", ctx);
        await dnsCommand(verified.scopePath, cliArgs, say);
        return { ok: true, outPath, report: readJsonIfExists(outPath), logs };
      },
    }),

    defineTool({
      name: "ai_mcp_audit",
      title: "Audit AI & MCP Endpoints",
      description: "Analyze MCP server manifests / AI source files offline and/or send guarded read-only discovery probes to in-scope AI/MCP URLs.",
      requiresSessionAuth: true,
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
      schema: z.strictObject({
        scope_path: scopePathField.optional(),
        mcp_snapshots: z.array(z.string().min(1)).default([]),
        source_files: z.array(z.string().min(1)).default([]),
        live_mcp_urls: z.array(z.string().url()).default([]),
        live_ai_urls: z.array(z.string().url()).default([]),
        out_path: z.string().min(1).optional(),
      }),
      async execute(args, ctx) {
        const wantsLive = args.live_mcp_urls.length > 0 || args.live_ai_urls.length > 0;
        const verified = verifyScopeAuthorization(resolveScopeArg(args.scope_path, ctx), {
          requireOpenWindow: wantsLive,
          requireNotKilled: wantsLive,
          ...(ctx.guardOptions !== undefined ? { guardOptions: ctx.guardOptions } : {}),
        });
        const outPath = resolve(args.out_path ?? `${verified.scopePath}.ai.json`);
        const { logs, say } = makeLogCollector("ai_mcp_audit", ctx);
        let staticReport: AiReport | undefined;
        if (args.mcp_snapshots.length > 0 || args.source_files.length > 0) {
          const cliArgs = ["--out", outPath];
          for (const m of args.mcp_snapshots) cliArgs.push("--mcp", m);
          for (const s of args.source_files) cliArgs.push("--source", s);
          await aiCommand(verified.scopePath, cliArgs, say);
          staticReport = readJsonIfExists(outPath) as AiReport | undefined;
        }
        if (wantsLive) {
          const ledger = createLedger(verified.scope, { dir: verified.evidenceDir });
          const recorder = createRecorder(verified.guard, ledger);
          const live = await probeLiveAiAndMcp({
            guard: verified.guard,
            recorder,
            mcpUrls: args.live_mcp_urls,
            aiUrls: args.live_ai_urls,
          });
          const findings = [...(staticReport?.findings ?? []), ...live.findings];
          const notTested = [...new Set([...(staticReport?.notTested ?? []), ...live.notTested])];
          const count = (sev: "critical" | "high" | "medium" | "low") => findings.filter((f) => f.severity === sev).length;
          const merged: AiReport = {
            schema: 1,
            tool: `stranger-test ${VERSION}`,
            generatedAt: new Date().toISOString(),
            summary: {
              serversChecked: (staticReport?.summary.serversChecked ?? 0) + args.live_mcp_urls.length,
              sourcesChecked: (staticReport?.summary.sourcesChecked ?? 0) + args.live_ai_urls.length,
              findings: findings.length,
              critical: count("critical"),
              high: count("high"),
              medium: count("medium"),
              low: count("low"),
            },
            findings,
            notTested,
          };
          writeJsonAtomic(outPath, merged);
        }
        return { ok: true, outPath, report: readJsonIfExists(outPath), logs };
      },
    }),

    defineTool({
      name: "egress_audit",
      title: "Audit Third-Party Data Egress",
      description: "Detect PII/credential leakage to third-party vendors and over-broad or stale OAuth grants.",
      requiresSessionAuth: true,
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true },
      schema: z.strictObject({
        scope_path: scopePathField.optional(),
        events_path: z.string().min(1).optional(),
        oauth_path: z.string().min(1).optional(),
        out_path: z.string().min(1).optional(),
      }),
      async execute(args, ctx) {
        const loaded = loadScopeWithoutWindowCheck(resolveScopeArg(args.scope_path, ctx));
        const outPath = resolve(args.out_path ?? `${loaded.scopePath}.egress.json`);
        const cliArgs = ["--out", outPath];
        if (args.events_path) cliArgs.push("--events", args.events_path);
        if (args.oauth_path) cliArgs.push("--oauth", args.oauth_path);
        const { logs, say } = makeLogCollector("egress_audit", ctx);
        await egressCommand(loaded.scopePath, cliArgs, say);
        return { ok: true, outPath, report: readJsonIfExists(outPath), logs };
      },
    }),

    defineTool({
      name: "anon_access_check",
      title: "Check Anonymous Backend Access",
      description: "Run Big Mode anonymous access check against authorized Supabase/app targets (limit=1 reads, pg_graphql __typename, verified read-only RPCs, optional common table guesses, optional validated env publishable key).",
      requiresSessionAuth: true,
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
      schema: z.strictObject({
        scope_path: scopePathField.optional(),
        target_url: z.string().url().optional(),
        supabase_ref: z.string().regex(/^[a-z]{20}$/).optional(),
        anon_key_env: z.string().regex(/^[A-Z_][A-Z0-9_]{0,127}$/).optional(),
        tables: z.array(z.string().regex(/^[A-Za-z_][A-Za-z0-9_]{0,62}$/)).max(200).default([]),
        guess_tables: z.boolean().default(false),
        endpoints: z.boolean().default(false),
        sql_paths: z.array(z.string().min(1)).default([]),
        catalog_path: z.string().min(1).optional(),
        max_requests: z.number().int().min(1).max(2000).optional(),
        recon_requests: z.number().int().min(1).max(2000).optional(),
        out_path: z.string().min(1).optional(),
        inventory_out: z.string().min(1).optional(),
      }),
      async execute(args, ctx) {
        const verified = verifyScopeAuthorization(resolveScopeArg(args.scope_path, ctx), {
          requireOpenWindow: true,
          requireNotKilled: true,
          ...(args.target_url !== undefined ? { targetUrl: args.target_url } : {}),
          ...(args.supabase_ref !== undefined ? { supabaseRef: args.supabase_ref } : {}),
          ...(ctx.guardOptions !== undefined ? { guardOptions: ctx.guardOptions } : {}),
        });
        const target = resolveTargetUrlFromScope(verified.scope, args.target_url, args.supabase_ref);
        const outPath = resolve(args.out_path ?? `${verified.scopePath}.anon.json`);
        const inventoryPath = resolve(args.inventory_out ?? `${verified.scopePath}.inventory.json`);
        const cliArgs = [target, "--out", outPath, "--inventory-out", inventoryPath];
        if (args.supabase_ref) cliArgs.push("--supabase", args.supabase_ref);
        if (args.anon_key_env) cliArgs.push("--anon-key-env", args.anon_key_env);
        if (args.guess_tables) cliArgs.push("--guess-tables");
        if (args.endpoints) cliArgs.push("--endpoints");
        if (args.catalog_path) cliArgs.push("--catalog", args.catalog_path);
        if (args.max_requests !== undefined) cliArgs.push("--max-requests", String(args.max_requests));
        if (args.recon_requests !== undefined) cliArgs.push("--recon-requests", String(args.recon_requests));
        for (const t of args.tables) cliArgs.push("--table", t);
        for (const s of args.sql_paths) cliArgs.push("--sql", s);
        const { logs, say } = makeLogCollector("anon_access_check", ctx);
        const exitCode = await anonCommand(verified.scope, verified.scopePath, verified.guard, cliArgs, say);
        return { ok: exitCode === ExitCode.OK, exitCode, outPath, inventoryPath, report: readJsonIfExists(outPath), logs };
      },
    }),

    defineTool({
      name: "isolation_check",
      title: "Two-Account Isolation Check",
      description: "Test horizontal IDOR, vertical escalation, tenant boundaries, and direct-API bypass using operator-supplied role tokens via env vars (GET only).",
      requiresSessionAuth: true,
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
      schema: z.strictObject({
        scope_path: scopePathField.optional(),
        isolation_config_path: z.string().min(1),
        inventory_path: z.string().min(1).optional(),
        max_requests: z.number().int().min(1).max(2000).optional(),
        out_path: z.string().min(1).optional(),
      }),
      async execute(args, ctx) {
        const verified = verifyScopeAuthorization(resolveScopeArg(args.scope_path, ctx), {
          requireOpenWindow: true,
          requireNotKilled: true,
          ...(ctx.guardOptions !== undefined ? { guardOptions: ctx.guardOptions } : {}),
        });
        const outPath = resolve(args.out_path ?? `${verified.scopePath}.isolation.json`);
        const cliArgs = [args.isolation_config_path, "--out", outPath];
        if (args.inventory_path) cliArgs.push("--inventory", args.inventory_path);
        if (args.max_requests !== undefined) cliArgs.push("--max-requests", String(args.max_requests));
        const { logs, say } = makeLogCollector("isolation_check", ctx);
        const exitCode = await isolateCommand(verified.scope, verified.scopePath, verified.guard, cliArgs, say);
        return { ok: exitCode === ExitCode.OK, exitCode, outPath, report: readJsonIfExists(outPath), logs };
      },
    }),

    defineTool({
      name: "mass_assignment_check",
      title: "Canary Mass-Assignment Check",
      description: "Update-only property injection test against owner-verified canary_* rows. Strictly requires canary_write action and emergency phone in scope.",
      requiresSessionAuth: true,
      annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
      schema: z.strictObject({
        scope_path: scopePathField.optional(),
        isolation_config_path: z.string().min(1),
        anon_report_path: z.string().min(1).optional(),
        ui_bundles: z.array(z.string().min(1)).default([]),
        max_requests: z.number().int().min(1).max(2000).optional(),
        out_path: z.string().min(1).optional(),
      }),
      async execute(args, ctx) {
        const verified = verifyScopeAuthorization(resolveScopeArg(args.scope_path, ctx), {
          requireOpenWindow: true,
          requireNotKilled: true,
          requiredActions: ["canary_write"],
          ...(ctx.guardOptions !== undefined ? { guardOptions: ctx.guardOptions } : {}),
        });
        const outPath = resolve(args.out_path ?? `${verified.scopePath}.mass-assignment.json`);
        const cliArgs = [args.isolation_config_path, "--out", outPath];
        if (args.anon_report_path) cliArgs.push("--anon-report", args.anon_report_path);
        for (const b of args.ui_bundles) cliArgs.push("--ui-bundle", b);
        if (args.max_requests !== undefined) cliArgs.push("--max-requests", String(args.max_requests));
        const { logs, say } = makeLogCollector("mass_assignment_check", ctx);
        const exitCode = await massAssignmentCommand(verified.scope, verified.scopePath, verified.guard, cliArgs, say);
        return { ok: exitCode === ExitCode.OK, exitCode, outPath, report: readJsonIfExists(outPath), logs };
      },
    }),

    defineTool({
      name: "storage_audit",
      title: "Audit Storage Exposure",
      description: "Review storage SQL policies, signed-URL TTL/guessability, and optional live bucket/object probes.",
      requiresSessionAuth: true,
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
      schema: z.strictObject({
        scope_path: scopePathField.optional(),
        sql_paths: z.array(z.string().min(1)).default([]),
        signed_urls: z.array(z.string().min(1)).default([]),
        project_ref: z.string().regex(/^[a-z]{20}$/).optional(),
        buckets: z.array(z.string().min(1)).default([]),
        private_paths: z.array(z.string().min(1)).default([]),
        anon_key_env: z.string().regex(/^[A-Z_][A-Z0-9_]{0,127}$/).optional(),
        out_path: z.string().min(1).optional(),
      }),
      async execute(args, ctx) {
        const wantsLive = args.project_ref !== undefined || args.buckets.length > 0 || args.private_paths.length > 0;
        const verified = verifyScopeAuthorization(resolveScopeArg(args.scope_path, ctx), {
          requireOpenWindow: wantsLive,
          requireNotKilled: wantsLive,
          ...(args.project_ref !== undefined ? { supabaseRef: args.project_ref } : {}),
          ...(ctx.guardOptions !== undefined ? { guardOptions: ctx.guardOptions } : {}),
        });
        const outPath = resolve(args.out_path ?? `${verified.scopePath}.storage.json`);
        const cliArgs = ["--out", outPath];
        for (const s of args.sql_paths) cliArgs.push("--sql", s);
        for (const u of args.signed_urls) cliArgs.push("--signed-url", u);
        if (args.project_ref) cliArgs.push("--project-ref", args.project_ref);
        for (const b of args.buckets) cliArgs.push("--bucket", b);
        for (const p of args.private_paths) cliArgs.push("--private-path", p);
        if (args.anon_key_env) cliArgs.push("--anon-key-env", args.anon_key_env);
        const { logs, say } = makeLogCollector("storage_audit", ctx);
        await storageCommand(verified.scopePath, cliArgs, [], say, wantsLive ? { scope: verified.scope, guard: verified.guard } : undefined);
        return { ok: true, outPath, report: readJsonIfExists(outPath), logs };
      },
    }),

    defineTool({
      name: "internals_audit",
      title: "Audit Database Internals",
      description: "Analyze Supabase Security Advisor JSON, SQL migrations, server secret-key paths, and live PostgreSQL catalog snapshots (TRACED evidence).",
      requiresSessionAuth: true,
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true },
      schema: z.strictObject({
        scope_path: scopePathField.optional(),
        advisor_path: z.string().min(1).optional(),
        sql_paths: z.array(z.string().min(1)).default([]),
        server_paths: z.array(z.string().min(1)).default([]),
        catalog_path: z.string().min(1).optional(),
        schemas: z.array(z.string().min(1)).default([]),
        anon_report_path: z.string().min(1).optional(),
        out_path: z.string().min(1).optional(),
      }),
      async execute(args, ctx) {
        const loaded = loadScopeWithoutWindowCheck(resolveScopeArg(args.scope_path, ctx));
        const outPath = resolve(args.out_path ?? `${loaded.scopePath}.internals.json`);
        const cliArgs = ["--out", outPath];
        if (args.advisor_path) cliArgs.push("--advisor", args.advisor_path);
        for (const s of args.sql_paths) cliArgs.push("--sql", s);
        for (const s of args.server_paths) cliArgs.push("--server", s);
        if (args.catalog_path) cliArgs.push("--catalog", args.catalog_path);
        for (const sc of args.schemas) cliArgs.push("--schema", sc);
        if (args.anon_report_path) cliArgs.push("--anon-report", args.anon_report_path);
        const { logs, say } = makeLogCollector("internals_audit", ctx);
        await internalsCommand(loaded.scopePath, cliArgs, [], say);
        return { ok: true, outPath, report: readJsonIfExists(outPath), logs };
      },
    }),

    defineTool({
      name: "secrets_scan",
      title: "Scan Secrets & Agent Configs",
      description: "Offline scan of bundles, repository files, agent configs (.claude/settings.json, mcp.json), and exported git history JSON (fingerprints only).",
      requiresSessionAuth: true,
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true },
      schema: z.strictObject({
        scope_path: scopePathField.optional(),
        bundle_paths: z.array(z.string().min(1)).default([]),
        repo_paths: z.array(z.string().min(1)).default([]),
        history_path: z.string().min(1).optional(),
        out_path: z.string().min(1).optional(),
      }),
      async execute(args, ctx) {
        const loaded = loadScopeWithoutWindowCheck(resolveScopeArg(args.scope_path, ctx));
        const outPath = resolve(args.out_path ?? `${loaded.scopePath}.secrets.json`);
        const cliArgs = ["--out", outPath];
        for (const b of args.bundle_paths) cliArgs.push("--bundle", b);
        for (const r of args.repo_paths) cliArgs.push("--repo", r);
        if (args.history_path) cliArgs.push("--history", args.history_path);
        const { logs, say } = makeLogCollector("secrets_scan", ctx);
        await secretsCommand(loaded.scopePath, cliArgs, [], say);
        return { ok: true, outPath, report: readJsonIfExists(outPath), logs };
      },
    }),

    defineTool({
      name: "deps_supply_chain",
      title: "Audit Dependencies & Supply Chain",
      description: "Parse lockfiles, match supplied OSV/KEV advisories, inspect lifecycle scripts, GitHub Actions pinning, and Next.js middleware-only auth.",
      requiresSessionAuth: true,
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true },
      schema: z.strictObject({
        scope_path: scopePathField.optional(),
        package_jsons: z.array(z.string().min(1)).default([]),
        lockfiles: z.array(z.string().min(1)).default([]),
        workflows: z.array(z.string().min(1)).default([]),
        source_files: z.array(z.string().min(1)).default([]),
        advisories_path: z.string().min(1).optional(),
        out_path: z.string().min(1).optional(),
      }),
      async execute(args, ctx) {
        const loaded = loadScopeWithoutWindowCheck(resolveScopeArg(args.scope_path, ctx));
        const outPath = resolve(args.out_path ?? `${loaded.scopePath}.deps.json`);
        const cliArgs = ["--out", outPath];
        for (const p of args.package_jsons) cliArgs.push("--package-json", p);
        for (const l of args.lockfiles) cliArgs.push("--lockfile", l);
        for (const w of args.workflows) cliArgs.push("--workflow", w);
        for (const s of args.source_files) cliArgs.push("--source", s);
        if (args.advisories_path) cliArgs.push("--advisories", args.advisories_path);
        const { logs, say } = makeLogCollector("deps_supply_chain", ctx);
        await depsCommand(loaded.scopePath, cliArgs, say);
        return { ok: true, outPath, report: readJsonIfExists(outPath), logs };
      },
    }),

    defineTool({
      name: "stack_detect",
      title: "Detect Environment & Infrastructure Stack",
      description: "Automatically detect deployment environment (production/staging/preview/development/unknown), hosting, backend, database (Neon/Supabase/Postgres/MySQL/PlanetScale/MongoDB/Turso/Firebase/etc.), auth, storage, and external services from reliable evidence only. Never prints secret values.",
      requiresSessionAuth: true,
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true },
      schema: z.strictObject({
        scope_path: scopePathField.optional(),
        target_url: z.string().url().optional(),
        inventory_path: z.string().min(1).optional(),
        dns_snapshot_path: z.string().min(1).optional(),
        package_jsons: z.array(z.string().min(1)).default([]),
        lockfiles: z.array(z.string().min(1)).default([]),
        source_files: z.array(z.string().min(1)).default([]),
        config_files: z.array(z.string().min(1)).default([]),
        env_var_names: z.array(z.string().min(1)).default([]),
        headers: z.record(z.string(), z.string()).optional(),
        html_snippet: z.string().max(200_000).optional(),
        out_path: z.string().min(1).optional(),
      }),
      async execute(args, ctx) {
        const loaded = loadScopeWithoutWindowCheck(resolveScopeArg(args.scope_path, ctx));
        const targetUrl = resolveTargetUrlFromScope(loaded.scope, args.target_url);
        const inventory = args.inventory_path ? (readJsonIfExists(resolve(args.inventory_path)) as Inventory | undefined) : undefined;
        const dnsSnapshot = args.dns_snapshot_path ? (readJsonIfExists(resolve(args.dns_snapshot_path)) as DnsSnapshot | undefined) : undefined;
        const readList = (paths: string[]) =>
          paths.map((p) => {
            const content = readFileSync(resolve(p), "utf8");
            if (Buffer.byteLength(content, "utf8") > 8 * 1024 * 1024) {
              throw new UsageError(`file ${p} exceeds 8 MiB limit for stack detection`);
            }
            return { name: p, content: content.replace(/^\uFEFF/, "") };
          });
        const derivedHeaders = args.headers ?? (
          inventory?.page.headerNames !== undefined
            ? Object.fromEntries(
                inventory.page.headerNames
                  .filter((n) => n !== "x-vercel-cache" && n !== "x-vercel-env" && n !== "strict-transport-security")
                  .map((n) => [n, "present"]),
              )
            : undefined
        );
        const report = detectStackAndEnvironment({
          targetUrl,
          ...(derivedHeaders !== undefined ? { headers: derivedHeaders } : {}),
          ...(args.html_snippet !== undefined ? { html: args.html_snippet } : {}),
          ...(inventory !== undefined ? { inventory } : {}),
          ...(dnsSnapshot !== undefined ? { dnsSnapshot } : {}),
          ...(args.package_jsons.length > 0 ? { packageJsons: readList(args.package_jsons) } : {}),
          ...(args.lockfiles.length > 0 ? { lockfiles: readList(args.lockfiles) } : {}),
          ...(args.source_files.length > 0 ? { sourceFiles: readList(args.source_files) } : {}),
          ...(args.config_files.length > 0 ? { configFiles: readList(args.config_files) } : {}),
          ...(args.env_var_names.length > 0 ? { envVarNames: args.env_var_names } : {}),
        });
        const outPath = resolve(args.out_path ?? `${loaded.scopePath}.stack.json`);
        writeJsonAtomic(outPath, report);
        return { ok: true, outPath, summary: summarizeStackDetection(report), report };
      },
    }),

    defineTool({
      name: "attack_plan_build",
      title: "Build Read-Only Attack Plan",
      description: "Derive prioritized read-only verification actions from structured inventory/discovery identifiers (never raw untrusted HTML).",
      requiresSessionAuth: true,
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true },
      schema: z.strictObject({
        target_origin: z.string().url(),
        inventory_path: z.string().min(1).optional(),
        graphql_endpoints: z.array(z.string()).default([]),
        ai_endpoints: z.array(z.string()).default([]),
        mcp_endpoints: z.array(z.string()).default([]),
        storage_endpoints: z.array(z.string()).default([]),
        openapi_endpoints: z.array(z.string()).default([]),
        max_steps: z.number().int().min(1).max(100).default(25),
      }),
      async execute(args) {
        const inventory = args.inventory_path
          ? (JSON.parse(readFileSync(resolve(args.inventory_path), "utf8")) as Inventory)
          : undefined;
        const plan = buildAttackPlan({
          targetOrigin: args.target_origin,
          ...(inventory !== undefined ? { inventory } : {}),
          extraEndpoints: {
            graphql: args.graphql_endpoints,
            ai: args.ai_endpoints,
            mcp: args.mcp_endpoints,
            storage: args.storage_endpoints,
            openapi: args.openapi_endpoints,
          },
          maxSteps: args.max_steps,
        });
        return { ok: true, plan };
      },
    }),

    defineTool({
      name: "scope_authorize_firebase",
      title: "Authorize Firebase Project in Scope",
      description: "Explicitly expand an existing scope.json to authorize safe, read-only checks against a named Firebase project ID (Firestore pageSize=1 and Storage maxResults=1). Requires explicit authorized: true confirmation.",
      requiresSessionAuth: true,
      annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true },
      schema: z.strictObject({
        scope_path: scopePathField.optional(),
        project_id: z.string().regex(/^[a-z0-9][a-z0-9-]{4,30}$/, "Firebase project ID"),
        authorized: z.literal(true).describe("Explicit confirmation authorizing read-only checks against this Firebase project"),
      }),
      async execute(args, ctx) {
        const scopePath = resolveScopeArg(args.scope_path, ctx);
        const raw = JSON.parse(readFileSync(scopePath, "utf8")) as {
          targets?: { hosts?: string[]; api_bases?: string[]; supabase_projects?: string[]; firebase_projects?: string[]; firebase_buckets?: string[] };
          [k: string]: unknown;
        };
        const current = raw.targets?.firebase_projects ?? [];
        const normalized = args.project_id.toLowerCase();
        const updated = [...new Set([...current, normalized])];
        raw.targets = {
          hosts: raw.targets?.hosts ?? [],
          api_bases: raw.targets?.api_bases ?? [],
          supabase_projects: raw.targets?.supabase_projects ?? [],
          firebase_projects: updated,
          firebase_buckets: raw.targets?.firebase_buckets ?? [],
        };
        parseScope(raw);
        writeJsonAtomic(scopePath, raw);
        const verified = verifyScopeAuthorization(scopePath, {
          requireOpenWindow: false,
          requireNotKilled: false,
          ...(ctx.guardOptions !== undefined ? { guardOptions: ctx.guardOptions } : {}),
        });
        ctx.bindScope(verified.summary);
        return {
          ok: true,
          scopePath,
          authorizedFirebaseProject: normalized,
          firebaseProjects: verified.summary.targets.firebaseProjects,
        };
      },
    }),

    defineTool({
      name: "firebase_audit",
      title: "Audit Authorized Firebase Project",
      description: "Run safe, non-destructive read-only Firestore (pageSize=1) and Firebase Storage listing (maxResults=1) checks, plus optional static review of actual .rules source files. Refuses unless project_id is authorized in scope.targets.firebase_projects. Never treats a public project ID or browser API key as a vulnerability by itself.",
      requiresSessionAuth: true,
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
      schema: z.strictObject({
        scope_path: scopePathField.optional(),
        project_id: z.string().regex(/^[a-z0-9][a-z0-9-]{4,30}$/, "Firebase project ID").optional(),
        storage_bucket: z.string().min(3).max(120).optional(),
        collections: z.array(z.string().regex(/^[A-Za-z0-9_-]{1,64}$/)).max(15).default([]),
        guess_collections: z.boolean().default(false).describe("Opt-in speculative default collection guessing (black-box default is false: probe only discovered evidence)"),
        rules_paths: z.array(z.string().min(1)).max(10).default([]),
        inventory_path: z.string().min(1).optional(),
        max_requests: z.number().int().min(1).max(25).default(12),
        out_path: z.string().min(1).optional(),
      }),
      async execute(args, ctx) {
        const verified = verifyScopeAuthorization(resolveScopeArg(args.scope_path, ctx), {
          requireOpenWindow: true,
          requireNotKilled: true,
          ...(ctx.guardOptions !== undefined ? { guardOptions: ctx.guardOptions } : {}),
        });
        const inventory = args.inventory_path ? (readJsonIfExists(resolve(args.inventory_path)) as Inventory | undefined) : undefined;
        const assessment = assessFirebaseScope(inventory, verified.scope);
        const projectId = args.project_id?.toLowerCase() ?? verified.scope.targets.firebase_projects[0] ?? assessment.projects[0]?.projectId;
        if (!projectId) {
          return { ok: true, status: "not_detected", assessment };
        }
        const storageBucket = args.storage_bucket ?? assessment.projects.find((p) => p.projectId.toLowerCase() === projectId)?.storageBucket;
        const discoveredCollections = inventory?.resources
          .filter((r) => r.kind === "firestore_collection")
          .map((r) => r.name) ?? [];
        const collections = args.collections.length > 0
          ? args.collections
          : [...new Set([
              ...discoveredCollections,
              ...(args.guess_collections ? DEFAULT_FIRESTORE_COLLECTIONS : []),
            ])].slice(0, 15);
        const rulesFiles = args.rules_paths.map((p) => {
          const full = resolve(p);
          const content = readFileSync(full, "utf8");
          if (Buffer.byteLength(content, "utf8") > 512 * 1024) {
            throw new UsageError(`rules file ${p} exceeds 512 KiB limit`);
          }
          return { name: p, content: content.replace(/^\uFEFF/, "") };
        });
        const ledger = createLedger(verified.scope, { dir: verified.evidenceDir });
        const recorder = createRecorder(verified.guard, ledger);
        const redactor = createRedactor();
        const report = await runFirebaseAudit({
          scope: verified.scope,
          guard: verified.guard,
          recorder,
          redactor,
          projectId,
          ...(storageBucket !== undefined ? { storageBucket } : {}),
          collections,
          allowDefaultGuesses: args.guess_collections,
          ...(rulesFiles.length > 0 ? { rulesFiles } : {}),
          maxRequests: args.max_requests,
        });
        const outPath = resolve(args.out_path ?? `${verified.scopePath}.firebase.${projectId}.json`);
        writeJsonAtomic(outPath, report);
        return { ok: true, outPath, summary: summarizeFirebaseAudit(report), report };
      },
    }),

    defineTool({
      name: "idor_analyze",
      title: "Analyze Exposed Identifiers & IDOR Surface",
      description: "Inspect inventory routes, API paths, Firestore/Storage resources, and optional response field lists to catalogue exposed identifiers and predictable IDs. Exposed identifiers are NEVER scored as vulnerabilities by themselves.",
      requiresSessionAuth: true,
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true },
      schema: z.strictObject({
        scope_path: scopePathField.optional(),
        inventory_path: z.string().min(1).optional(),
        response_fields: z.array(z.strictObject({
          location: z.string().min(1).max(300),
          fields: z.array(z.string().min(1).max(120)).max(200),
        })).max(50).default([]),
        out_path: z.string().min(1).optional(),
      }),
      async execute(args, ctx) {
        const loaded = loadScopeWithoutWindowCheck(resolveScopeArg(args.scope_path, ctx));
        const invPath = args.inventory_path ? resolve(args.inventory_path) : `${loaded.scopePath}.inventory.json`;
        const inventory = readJsonIfExists(invPath) as Inventory | undefined;
        const report = analyzeIdentifierExposure(inventory, args.response_fields);
        const outPath = resolve(args.out_path ?? `${loaded.scopePath}.idor.json`);
        writeJsonAtomic(outPath, report);
        return { ok: true, outPath, report };
      },
    }),

    defineTool({
      name: "report_build",
      title: "Build Unified Audit Report",
      description: "Merge phase JSON outputs into a single redacted AuditReport (JSON, Markdown, or HTML) with explicit auditStatus, check breakdown, confirmed vs unverified findings, severity caps, CWEs, and next steps.",
      requiresSessionAuth: true,
      annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true },
      schema: z.strictObject({
        scope_path: scopePathField.optional(),
        inventory: z.string().min(1).optional(),
        anon: z.string().min(1).optional(),
        isolation: z.string().min(1).optional(),
        mass_assignment: z.string().min(1).optional(),
        internals: z.string().min(1).optional(),
        storage: z.string().min(1).optional(),
        secrets: z.string().min(1).optional(),
        auth: z.string().min(1).optional(),
        web: z.string().min(1).optional(),
        deps: z.string().min(1).optional(),
        dns: z.string().min(1).optional(),
        ai: z.string().min(1).optional(),
        egress: z.string().min(1).optional(),
        firebase: z.string().min(1).optional(),
        audit_status: z.enum(["completed", "partial", "blocked", "failed"]).optional(),
        auth_requirement: z.enum(["required", "not_required", "unknown"]).optional(),
        completed_checks: z.array(z.string()).optional(),
        failed_checks: z.array(z.string()).optional(),
        blocked_checks: z.array(z.string()).optional(),
        not_performed_checks: z.array(z.string()).optional(),
        next_steps: z.array(z.string()).optional(),
        format: z.enum(["json", "md", "html"]).default("json"),
        out_path: z.string().min(1).optional(),
      }),
      async execute(args, ctx) {
        const loaded = loadScopeWithoutWindowCheck(resolveScopeArg(args.scope_path, ctx));
        const outPath = resolve(args.out_path ?? `${loaded.scopePath}.report.${args.format}`);
        const cliArgs = ["--format", args.format, "--out", outPath];
        const mapping: [string, string | undefined][] = [
          ["--inventory", args.inventory],
          ["--anon", args.anon],
          ["--isolation", args.isolation],
          ["--mass-assignment", args.mass_assignment],
          ["--internals", args.internals],
          ["--storage", args.storage],
          ["--secrets", args.secrets],
          ["--auth", args.auth],
          ["--web", args.web],
          ["--deps", args.deps],
          ["--dns", args.dns],
          ["--ai", args.ai],
          ["--egress", args.egress],
          ["--firebase", args.firebase],
        ];
        for (const [flag, value] of mapping) {
          if (value !== undefined) cliArgs.push(flag, value);
        }
        const { logs, say } = makeLogCollector("report_build", ctx);
        await reportCommand(loaded.scope, loaded.scopePath, cliArgs, say, {
          ...(args.audit_status !== undefined ? { auditStatus: args.audit_status } : {}),
          ...(args.auth_requirement !== undefined ? { authRequirement: args.auth_requirement } : {}),
          ...(args.completed_checks !== undefined ? { completedChecks: args.completed_checks } : {}),
          ...(args.failed_checks !== undefined ? { failedChecks: args.failed_checks } : {}),
          ...(args.blocked_checks !== undefined ? { blockedChecks: args.blocked_checks } : {}),
          ...(args.not_performed_checks !== undefined ? { notPerformedChecks: args.not_performed_checks } : {}),
          ...(args.next_steps !== undefined ? { nextSteps: args.next_steps } : {}),
        });
        return { ok: true, reportPath: outPath, report: args.format === "json" ? readJsonIfExists(outPath) : undefined, logs };
      },
    }),

    defineTool({
      name: "fix_plan",
      title: "Generate Remediation Plan",
      description: "Generate SQL remediation migrations and PR markdown from an AuditReport JSON file.",
      requiresSessionAuth: true,
      annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true },
      schema: z.strictObject({
        scope_path: scopePathField.optional(),
        report_path: z.string().min(1),
        sql_out: z.string().min(1).optional(),
        pr_out: z.string().min(1).optional(),
      }),
      async execute(args, ctx) {
        const loaded = loadScopeWithoutWindowCheck(resolveScopeArg(args.scope_path, ctx));
        const sqlOut = resolve(args.sql_out ?? `${loaded.scopePath}.fix.sql`);
        const prOut = resolve(args.pr_out ?? `${loaded.scopePath}.fix-pr.md`);
        const { logs, say } = makeLogCollector("fix_plan", ctx);
        fixCommand(loaded.scopePath, ["--report", args.report_path, "--sql-out", sqlOut, "--out", prOut], say);
        return { ok: true, sqlOut, prOut, logs };
      },
    }),

    defineTool({
      name: "retest_diff",
      title: "Compare Before/After Audit Reports",
      description: "Diff two AuditReport JSON files to report FIXED, STILL_OPEN, NEW, and INCONCLUSIVE entries plus regression status.",
      requiresSessionAuth: true,
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true },
      schema: z.strictObject({
        before_report_path: z.string().min(1),
        after_report_path: z.string().min(1),
        out_path: z.string().min(1).optional(),
      }),
      async execute(args, ctx) {
        const outPath = args.out_path ? resolve(args.out_path) : undefined;
        const cliArgs = [args.before_report_path, args.after_report_path];
        if (outPath) cliArgs.push("--out", outPath);
        const { logs, say } = makeLogCollector("retest_diff", ctx);
        const exitCode = retestCommand(cliArgs, say);
        return {
          ok: true,
          regressed: exitCode === ExitCode.REGRESSION,
          exitCode,
          ...(outPath ? { outPath, diff: readJsonIfExists(outPath) } : {}),
          logs,
        };
      },
    }),

    defineTool({
      name: "sarif_export",
      title: "Export SARIF 2.1.0",
      description: "Convert an AuditReport JSON file into SARIF 2.1.0 for GitHub Code Scanning / CI gates.",
      requiresSessionAuth: true,
      annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true },
      schema: z.strictObject({
        report_path: z.string().min(1),
        out_path: z.string().min(1).optional(),
        fail_on: z.enum(["critical", "high"]).optional(),
      }),
      async execute(args, ctx) {
        const outPath = resolve(args.out_path ?? `${resolve(args.report_path)}.sarif`);
        const cliArgs = [args.report_path, "--out", outPath];
        if (args.fail_on) cliArgs.push("--fail-on", args.fail_on);
        const { logs, say } = makeLogCollector("sarif_export", ctx);
        const exitCode = sarifCommand(cliArgs, say);
        return { ok: true, outPath, gateFailed: exitCode === ExitCode.REGRESSION, exitCode, logs };
      },
    }),

    defineTool({
      name: "evidence_verify",
      title: "Verify Evidence Ledger",
      description: "Read-only hash-chain and budget reconciliation check on the evidence ledger next to scope.json. Works after the engagement window closes.",
      requiresSessionAuth: true,
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true },
      schema: z.strictObject({
        scope_path: scopePathField.optional(),
      }),
      async execute(args, ctx) {
        const loaded = loadScopeWithoutWindowCheck(resolveScopeArg(args.scope_path, ctx));
        const ledgerPath = join(loaded.evidenceDir, LEDGER_FILE);
        if (!existsSync(ledgerPath)) throw new UsageError(`no ledger at ${ledgerPath}`);
        const report = verifyLedger(loaded.evidenceDir);
        let requests = 0;
        let failures = 0;
        if (report.ok) {
          const state = readLedgerState(ledgerPath);
          const init = state.entries.find((e) => e.line.type === "init")?.line;
          if (init?.type === "init" && init.engagement !== loaded.engagementId) {
            report.problems.push("the ledger belongs to a different engagement than this scope file");
          }
          for (const { line } of state.entries) {
            if (line.type === "request") requests++;
            else if (line.type === "failure") failures++;
          }
          try {
            const counted = fileBudget({
              max: loaded.scope.limits.max_requests,
              intervalMs: 1,
              path: `${loaded.scopePath}.usage.json`,
              engagement: loaded.engagementId,
            }).used();
            if (requests + failures < counted) {
              report.problems.push(`the budget counted ${counted} requests but the ledger accounts for only ${requests + failures}: some traffic was not recorded`);
            }
          } catch {
            report.warnings.push("the usage file could not be read, so the ledger could not be compared with the request count");
          }
          report.ok = report.problems.length === 0;
        }
        return { ...report, requests, failures };
      },
    }),

    defineTool({
      name: "evidence_purge",
      title: "Purge Raw Capture Files",
      description: "Delete capture files after report delivery while keeping the hash-chained ledger and recording the report SHA-256.",
      requiresSessionAuth: true,
      annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: false },
      schema: z.strictObject({
        scope_path: scopePathField.optional(),
        report_path: z.string().min(1),
      }),
      async execute(args, ctx) {
        const loaded = loadScopeWithoutWindowCheck(resolveScopeArg(args.scope_path, ctx));
        if (!existsSync(join(loaded.evidenceDir, LEDGER_FILE))) {
          throw new UsageError("no ledger found next to this scope file; nothing to purge");
        }
        const purged = createLedger(loaded.scope).purge({ reportPath: resolve(args.report_path) });
        return { ok: true, deletedCount: purged.deleted.length, ...purged };
      },
    }),

    defineTool({
      name: "auth_lifecycle_assess",
      title: "Assess Conditional Auth Requirement",
      description: "Inspect actual unauthenticated inventory/anon/web outputs to decide whether authenticated testing is needed and which tier (client credentials vs authorized temp accounts) is available.",
      requiresSessionAuth: true,
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true },
      schema: z.strictObject({
        scope_path: scopePathField.optional(),
        target_url: z.string().url().optional(),
        inventory_path: z.string().min(1).optional(),
        anon_report_path: z.string().min(1).optional(),
        web_report_path: z.string().min(1).optional(),
        temp_auth_config_path: z.string().min(1).optional(),
      }),
      async execute(args, ctx) {
        const verified = verifyScopeAuthorization(resolveScopeArg(args.scope_path, ctx), {
          requireOpenWindow: false,
          requireNotKilled: false,
        });
        const targetOrigin = new URL(resolveTargetUrlFromScope(verified.scope, args.target_url)).origin;
        const inventory = args.inventory_path ? (readJsonIfExists(resolve(args.inventory_path)) as Inventory | undefined) : undefined;
        const anon = args.anon_report_path ? (readJsonIfExists(resolve(args.anon_report_path)) as AnonReport | undefined) : undefined;
        const web = args.web_report_path
          ? (readJsonIfExists(resolve(args.web_report_path)) as { observations?: Array<{ path: string; headStatus: number | null; optionsStatus: number | null; headerNames?: string[] }> } | undefined)
          : undefined;
        const invWafObservations = inventory?.blockedByWaf
          ? [{
              path: new URL(inventory.page.url.startsWith("http") ? inventory.page.url : `${targetOrigin}${inventory.page.url.startsWith("/") ? "" : "/"}${inventory.page.url}`).pathname,
              headStatus: inventory.page.status,
              optionsStatus: null,
              headerNames: inventory.page.headerNames ?? [],
            }]
          : [];
        const webObservations = [...(web?.observations ?? []), ...invWafObservations];
        const assessment = detectAuthRequirement({
          targetOrigin,
          ...(inventory !== undefined ? { inventory } : {}),
          ...(anon !== undefined ? { anon } : {}),
          ...(webObservations.length > 0 ? { webObservations } : {}),
        });
        const envRoles = Object.keys(resolveClientEnvTokens());
        const tempPolicy = args.temp_auth_config_path
          ? loadTempAuthConfig(args.temp_auth_config_path)
          : verified.scope.temp_accounts;
        const tempAuthorized = verified.scope.allowed_actions.includes("temp_account_test") && tempPolicy !== undefined;
        const firebaseAssessment = assessFirebaseScope(inventory, verified.scope);
        const identifierExposure = inventory !== undefined ? analyzeIdentifierExposure(inventory) : undefined;
        const recommendedStrategy = assessment.wafChallengeDetected && assessment.authRequirement !== "required"
          ? "blocked_by_waf"
          : assessment.auditStatus === "degraded" && assessment.authRequirement === "unknown"
            ? "unknown_server_error"
            : assessment.authRequirement === "not_required"
              ? "not_needed"
              : envRoles.length > 0
                ? "client_credentials"
                : tempAuthorized
                  ? "temp_accounts"
                  : "auth_required_not_authorized";
        return {
          ok: true,
          auditStatus: assessment.auditStatus,
          authRequirement: assessment.authRequirement,
          assessment,
          includeFirstPartyBackends: verified.scope.authorization.include_first_party_backends,
          clientEnvRolesAvailable: envRoles,
          tempAccountsAuthorized: tempAuthorized,
          firebaseAssessment,
          ...(identifierExposure !== undefined
            ? {
                identifierExposure: {
                  totalIdentifiers: identifierExposure.totalIdentifiers,
                  predictableCount: identifierExposure.predictableCount,
                  byKind: identifierExposure.byKind,
                },
              }
            : {}),
          recommendedStrategy,
          nextSteps: [
            ...assessment.nextSteps,
            ...firebaseAssessment.projects.filter((p) => !p.authorizedInScope && p.authorizationPrompt).map((p) => p.authorizationPrompt!),
          ],
        };
      },
    }),

    defineTool({
      name: "temp_account_run",
      title: "Run Authorized Temporary-Account Test & Cleanup",
      description: "Provision up to 2 minimal temporary test accounts (ONLY when temp_account_test is explicitly authorized in scope), run authenticated isolation probes on protected routes, delete all created data/sessions/accounts, and verify cleanup.",
      requiresSessionAuth: true,
      annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: true },
      schema: z.strictObject({
        scope_path: scopePathField.optional(),
        target_url: z.string().url().optional(),
        protected_routes: z.array(z.string().url()).max(25).default([]),
        temp_auth_config_path: z.string().min(1).optional(),
        out_path: z.string().min(1).optional(),
      }),
      async execute(args, ctx) {
        const verified = verifyScopeAuthorization(resolveScopeArg(args.scope_path, ctx), {
          requireOpenWindow: true,
          requireNotKilled: true,
          requiredActions: ["temp_account_test"],
          ...(args.target_url !== undefined ? { targetUrl: args.target_url } : {}),
          ...(ctx.guardOptions !== undefined ? { guardOptions: ctx.guardOptions } : {}),
        });
        const policy = args.temp_auth_config_path
          ? loadTempAuthConfig(args.temp_auth_config_path)
          : verified.scope.temp_accounts;
        if (policy === undefined) {
          throw new UsageError("temp_account_run requires temp_accounts in scope.json or temp_auth_config_path");
        }
        const targetOrigin = new URL(resolveTargetUrlFromScope(verified.scope, args.target_url)).origin;
        const { logs, say } = makeLogCollector("temp_account_run", ctx);
        const isoOutPath = resolve(args.out_path ?? `${verified.scopePath}.isolation.json`);

        const lifecycle = await runWithTempAccounts(
          { scope: verified.scope, policy, say },
          async (accounts, roles) => {
            const config = buildTempAccountIsolationConfig(targetOrigin, args.protected_routes, roles, accounts);
            const ledger = createLedger(verified.scope, { dir: verified.evidenceDir });
            const recorder = createRecorder(verified.guard, ledger);
            const redactor = createRedactor();
            const report = await runIsolation({ guard: verified.guard, recorder, redactor, config, ledger });
            writeIsolationReportFile(isoOutPath, report);
            return report;
          },
        );
        return {
          ok: lifecycle.error === undefined && lifecycle.cleanup.fullyClean,
          accountsUsed: lifecycle.accountsUsed,
          cleanup: lifecycle.cleanup,
          isolationOutPath: lifecycle.result !== undefined ? isoOutPath : undefined,
          isolationSummary: lifecycle.result?.summary,
          ...(lifecycle.error !== undefined ? { executionError: (lifecycle.error as Error).message } : {}),
          logs,
        };
      },
    }),

    defineTool({
      name: "ai_agent_run",
      title: "Run AI-Driven Big Mode Execution Loop",
      description: "Execute a multi-step Big Mode workflow driven by a configured LLM. After each MCP tool call, the AI analyzes the actual output, decides whether more information or parameter adjustments are needed, avoids duplicate calls, and stops with a grounded final summary.",
      requiresSessionAuth: true,
      annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
      schema: z.strictObject({
        goal: z.string().min(3).max(2000),
        scope_path: scopePathField.optional(),
        max_steps: z.number().int().min(1).max(25).default(8),
        model: z.string().min(1).optional(),
        base_url: z.string().url().optional(),
        api_key_env: z.string().regex(/^[A-Z_][A-Z0-9_]{0,127}$/).optional(),
        out_path: z.string().min(1).optional(),
      }),
      async execute(args, ctx) {
        const scopePath = resolveScopeArg(args.scope_path, ctx);
        const llmConfig = resolveLlmConfig({
          ...(args.model !== undefined ? { model: args.model } : {}),
          ...(args.base_url !== undefined ? { baseUrl: args.base_url } : {}),
          ...(args.api_key_env !== undefined ? { apiKeyEnv: args.api_key_env } : {}),
        });
        const llm = createLlmClient(llmConfig);
        const runResult = await runAiAgentLoop({
          goal: args.goal,
          scopePath,
          llm,
          maxSteps: args.max_steps,
          invoker: {
            listToolDescriptors: () => ctx.listToolDescriptors(),
            callTool: (name, toolArgs) => ctx.callTool(name, toolArgs),
          },
          onEvent: (event) => {
            ctx.onProgress?.({
              level: event.type === "failed" || event.type === "tool_error" ? "warning" : "info",
              logger: "stranger-test.ai_agent",
              message: `[step ${event.step}] ${event.type}: ${event.message}`,
              ...(event.data !== undefined ? { data: event.data } : {}),
            });
          },
        });
        if (args.out_path) {
          writeJsonAtomic(resolve(args.out_path), runResult);
        }
        return { ok: runResult.status !== "failed", ...runResult };
      },
    }),
  ];
}

export function toMcpToolDescriptor(tool: McpToolDefinition): McpToolDescriptor {
  const schemaObj = z.toJSONSchema(tool.schema) as Record<string, unknown>;
  delete schemaObj["$schema"];
  return {
    name: tool.name,
    title: tool.title,
    description: tool.description,
    inputSchema: schemaObj,
    annotations: tool.annotations,
  };
}

export function formatToolError(err: unknown): McpToolResult {
  let payload: McpToolErrorPayload;
  if (err instanceof ReconAbort) {
    const retryable = !NON_RETRYABLE_ERROR_CODES.has(err.code);
    payload = {
      ok: false,
      error: {
        code: err.code,
        exitCode: ExitCode[err.code as keyof typeof ExitCode] ?? ExitCode.INTERNAL,
        message: err.message,
        retryable,
      },
    };
  } else if (err instanceof StrangerTestError) {
    const retryable = !NON_RETRYABLE_ERROR_CODES.has(err.code);
    const suggestion = err.code === "USAGE"
      ? "Review the tool inputSchema and retry with corrected parameters."
      : err.code === "AUTHORIZATION_MISSING" || err.code === "SCOPE_NOT_FOUND" || err.code === "SCOPE_INVALID"
        ? "Provide a valid, owner-approved scope.json and required session auth token."
        : err.code === "WINDOW_EXPIRED" || err.code === "WINDOW_NOT_OPEN"
          ? "Update or renew the authorized engagement window in scope.json."
          : err.code === "KILL_SWITCH"
            ? "Remove the STOP file only when the owner authorizes resuming."
            : err.code === "OUT_OF_SCOPE"
              ? "Target is outside scope.targets; use an in-scope target or update scope.json with owner approval."
              : undefined;
    payload = {
      ok: false,
      error: {
        code: err.code,
        exitCode: err.exitCode,
        message: err.message,
        retryable,
        ...(suggestion !== undefined ? { suggestion } : {}),
        ...(err.details !== undefined ? { details: err.details } : {}),
      },
    };
  } else {
    payload = {
      ok: false,
      error: {
        code: "INTERNAL",
        exitCode: ExitCode.INTERNAL,
        message: (err as Error)?.message ?? String(err),
        retryable: false,
      },
    };
  }
  return {
    content: [{ type: "text", text: JSON.stringify(payload, null, 2) }],
    structuredContent: payload as unknown as Record<string, unknown>,
    isError: true,
  };
}
