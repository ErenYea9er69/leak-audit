import { existsSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { buildAttackPlan } from "../agent/planner.js";
import { detectStackAndEnvironment, summarizeStackDetection, type StackDetectionReport } from "../detect/stack.js";
import { aiCommand } from "../ai/command.js";
import { probeLiveAiAndMcp } from "../ai/live.js";
import type { AiReport } from "../ai/types.js";
import { anonCommand } from "../anon/command.js";
import { authCommand } from "../auth/command.js";
import {
  buildTempAccountIsolationConfig,
  detectAuthRequirement,
  loadTempAuthConfig,
  resolveClientEnvTokens,
  runWithTempAccounts,
  summarizeConditionalAuth,
  type ConditionalAuthResult,
} from "../auth/conditional.js";
import type { AnonReport } from "../anon/types.js";
import { crawlWithBrowser, type BrowserCrawlResult } from "../browser/crawler.js";
import { buildAutoIsolationConfig } from "../isolation/auto.js";
import { runIsolation } from "../isolation/run.js";
import { summarizeIsolation, writeIsolationReportFile } from "../isolation/report.js";
import { depsCommand } from "../deps/command.js";
import { analyzeDnsSnapshot, summarizeDns } from "../dns/checks.js";
import type { DnsSnapshot } from "../dns/types.js";
import { dnsCommand } from "../dns/command.js";
import { collectLiveDnsSnapshot } from "../dns/live.js";
import { runEgressAudit, summarizeEgress } from "../egress/checks.js";
import { egressCommand } from "../egress/command.js";
import { extractVendorEventsFromRequests } from "../egress/capture.js";
import { ExitCode, OutOfScopeError, StrangerTestError, UsageError } from "../errors.js";
import { createGuard, type Guard, type GuardOptions } from "../guard.js";
import { analyzeIdentifierExposure, type IdentifierExposureReport } from "../idor/analyze.js";
import { internalsCommand } from "../internals/command.js";
import { isolateCommand } from "../isolation/command.js";
import { createLedger } from "../ledger.js";
import { massAssignmentCommand } from "../mass-assignment/command.js";
import { createRecorder } from "../recorder.js";
import { createRedactor } from "../redact.js";
import { ReconAbort } from "../recon/fetcher.js";
import { summarize, writeInventoryFile, type Inventory } from "../recon/inventory.js";
import { runRecon } from "../recon/recon.js";
import { reportCommand } from "../report/command.js";
import { assessFirebaseScope, DEFAULT_FIRESTORE_COLLECTIONS, runFirebaseAudit, summarizeFirebaseAudit, type FirebaseScopeAssessment } from "../firebase/audit.js";
import type { AuditReport, AuditStatus } from "../report/types.js";
import type { Scope } from "../scope.js";
import { secretsCommand } from "../secrets/command.js";
import { isUrlInScope } from "../security/auth-context.js";
import { expandFirstPartyBackendScope, type FirstPartyExpansionResult } from "../security/first-party-scope.js";
import { storageCommand } from "../storage/command.js";
import { VERSION } from "../version.js";
import { webCommand } from "../web/command.js";

export const AUDIT_USAGE = `  stranger-test audit <scope.json> [--target <https-url>] [--supabase <ref>] [--anon-key-env NAME]
                                   [--isolation <file>] [--temp-auth-config <file>] [--no-auto-auth]
                                   [--mass-assignment] [--catalog <file>] [--sql <path>]...
                                   [--bucket <name>]... [--guess-tables] [--no-browser] [--no-dns]
                                   [--secrets-bundle <path>]... [--secrets-repo <path>]...
                                   [--package-json <f>]... [--lockfile <f>]... [--workflow <f>]... [--advisories <f>]
                                   [--dns-snapshot <f>] [--mcp-snapshot <f>]... [--ai-source <f>]...
                                   [--events <f>] [--oauth <f>]
                                   [--format html|md|json] [--out <file>]`;

export const AUDIT_DESCRIPTION = `audit     Big Mode (only supported audit mode): ID-free first security audit backed by a real scope.json.
          Always runs all unauthenticated checks first (recon, browser, planner, web, auth, DNS/TLS, AI/MCP, egress,
          anon, storage, internals, secrets, deps), then conditionally switches to authenticated testing using
          client-provided credentials or explicitly authorized temporary accounts (with verified cleanup).`;

export interface AuditCommandOptions {
  scope: Scope;
  scopePath: string;
  guard: Guard;
  guardOptions?: GuardOptions;
  targetUrl: string;
  supabaseRef?: string;
  args: string[];
  say?: (line: string) => void;
  tempAuthTransport?: typeof fetch;
  tempAuthResolveHost?: (host: string) => Promise<readonly string[]>;
  env?: NodeJS.ProcessEnv;
}

export interface BigModeRunResult {
  exitCode: number;
  auditStatus: AuditStatus;
  targetUrl: string;
  ran: string[];
  failed: string[];
  blocked: string[];
  skipped: string[];
  artifacts: Record<string, string>;
  reportPath: string;
  stackDetection: StackDetectionReport;
  conditionalAuth: ConditionalAuthResult;
  firebaseAssessment: FirebaseScopeAssessment;
  firstPartyAdded?: FirstPartyExpansionResult["added"];
  identifierExposure?: {
    totalIdentifiers: number;
    predictableCount: number;
    byKind: IdentifierExposureReport["byKind"];
  };
  nextSteps: string[];
  reportSummary?: {
    headline: string;
    auditStatus: AuditStatus;
    authRequirement: AuditReport["authRequirement"];
    checkBreakdown: AuditReport["checkBreakdown"];
    counts: AuditReport["counts"];
    phasesRun: AuditReport["phasesRun"];
    notTestedCount: number;
  };
}

function writeJsonAtomic(path: string, data: unknown): void {
  const tmp = `${path}.${process.pid}.tmp`;
  writeFileSync(tmp, `${JSON.stringify(data, null, 2)}\n`, { mode: 0o600 });
  renameSync(tmp, path);
}

export async function runBigModeAudit(opts: AuditCommandOptions): Promise<BigModeRunResult> {
  const { scope, scopePath, guard, targetUrl, supabaseRef } = opts;
  const say = opts.say ?? ((line: string) => void process.stdout.write(`${line}\n`));

  if (!isUrlInScope(scope, targetUrl)) {
    throw new OutOfScopeError(`${new URL(targetUrl).hostname} is not declared in scope.targets`);
  }

  let effectiveSupabaseArg = supabaseRef;
  let anonKeyEnv: string | undefined;
  let isolationPath: string | undefined;
  let tempAuthConfigPath: string | undefined;
  let autoAuth = true;
  let runMassAssign = false;
  let catalogPath: string | undefined;
  const sqlPaths: string[] = [];
  const buckets: string[] = [];
  const secretsBundles: string[] = [];
  const secretsRepos: string[] = [];
  const packageJsons: string[] = [];
  const lockfiles: string[] = [];
  const workflows: string[] = [];
  let advisoriesPath: string | undefined;
  let dnsSnapshotPath: string | undefined;
  const mcpSnapshots: string[] = [];
  const aiSources: string[] = [];
  let eventsPath: string | undefined;
  let oauthPath: string | undefined;
  let guessTables = false;
  let skipBrowser = false;
  let skipDns = false;
  let format: "html" | "md" | "json" = "html";
  let outPath: string | undefined;

  const needVal = (flag: string, value: string | undefined): string => {
    if (value === undefined || value.trim() === "") throw new UsageError(`${flag} needs a value`);
    return value;
  };

  for (let i = 0; i < opts.args.length; i++) {
    const f = opts.args[i]!;
    if (f === "--target") {
      i++;
    } else if (f === "--supabase") {
      effectiveSupabaseArg = needVal(f, opts.args[++i]);
      if (!/^[a-z]{20}$/.test(effectiveSupabaseArg)) throw new UsageError("--supabase must be a 20-letter lowercase project ref");
    } else if (f === "--anon-key-env") {
      const v = needVal(f, opts.args[++i]);
      if (!/^[A-Z_][A-Z0-9_]{0,127}$/.test(v)) throw new UsageError("--anon-key-env needs an uppercase environment variable name");
      anonKeyEnv = v;
    } else if (f === "--isolation") {
      isolationPath = needVal(f, opts.args[++i]);
    } else if (f === "--temp-auth-config") {
      tempAuthConfigPath = needVal(f, opts.args[++i]);
    } else if (f === "--no-auto-auth") {
      autoAuth = false;
    } else if (f === "--mass-assignment") {
      runMassAssign = true;
    } else if (f === "--catalog") {
      catalogPath = needVal(f, opts.args[++i]);
    } else if (f === "--sql") {
      sqlPaths.push(needVal(f, opts.args[++i]));
    } else if (f === "--bucket") {
      buckets.push(needVal(f, opts.args[++i]));
    } else if (f === "--secrets-bundle") {
      secretsBundles.push(needVal(f, opts.args[++i]));
    } else if (f === "--secrets-repo") {
      secretsRepos.push(needVal(f, opts.args[++i]));
    } else if (f === "--package-json") {
      packageJsons.push(needVal(f, opts.args[++i]));
    } else if (f === "--lockfile") {
      lockfiles.push(needVal(f, opts.args[++i]));
    } else if (f === "--workflow") {
      workflows.push(needVal(f, opts.args[++i]));
    } else if (f === "--advisories") {
      advisoriesPath = needVal(f, opts.args[++i]);
    } else if (f === "--dns-snapshot") {
      dnsSnapshotPath = needVal(f, opts.args[++i]);
    } else if (f === "--mcp-snapshot") {
      mcpSnapshots.push(needVal(f, opts.args[++i]));
    } else if (f === "--ai-source") {
      aiSources.push(needVal(f, opts.args[++i]));
    } else if (f === "--events") {
      eventsPath = needVal(f, opts.args[++i]);
    } else if (f === "--oauth") {
      oauthPath = needVal(f, opts.args[++i]);
    } else if (f === "--guess-tables") {
      guessTables = true;
    } else if (f === "--no-browser") {
      skipBrowser = true;
    } else if (f === "--no-dns") {
      skipDns = true;
    } else if (f === "--format") {
      const v = opts.args[++i];
      if (v !== "html" && v !== "md" && v !== "json") throw new UsageError("--format must be html, md, or json");
      format = v;
    } else if (f === "--out") {
      outPath = resolve(needVal(f, opts.args[++i]));
    } else {
      throw new UsageError(`unknown option for audit: ${f}`);
    }
  }

  const base = resolve(scopePath);
  const evidenceDir = `${base}.evidence`;
  const targetOrigin = new URL(targetUrl).origin;
  const targetHost = new URL(targetUrl).hostname.toLowerCase();
  const reportPath = outPath ?? `${base}.report.${format}`;
  const reportArgs: string[] = ["--format", format, "--out", reportPath];

  const ran: string[] = [];
  const failed: string[] = [];
  const blocked: string[] = [];
  const skipped: string[] = [];
  const artifacts: Record<string, string> = {};
  let activeScope = scope;
  let activeGuard = guard;
  let firstPartyAdded: FirstPartyExpansionResult["added"] = [];
  let originBlockedByWaf = false;

  const runPhase = async (label: string, fn: () => Promise<void>): Promise<void> => {
    say(`\n=== ${label} ===`);
    try {
      await fn();
      ran.push(label);
    } catch (e) {
      if (e instanceof ReconAbort) {
        say(`  stopped (${e.code}): ${e.message}`);
        failed.push(`${label} (aborted: ${e.code})`);
        skipped.push(`${label} (aborted: ${e.code})`);
        return;
      }
      if (e instanceof StrangerTestError) {
        say(`  failed (${e.code}): ${e.message}`);
        failed.push(`${label} (${e.code}: ${e.message})`);
        skipped.push(`${label} (${e.code}: ${e.message})`);
        return;
      }
      throw e;
    }
  };

  // 1. Before-login: Recon (skipped only when targeting a direct Supabase project host with env key)
  const isDirectSupabaseTarget = /^[a-z]{20}\.supabase\.co$/.test(targetHost);
  const inventoryPath = `${base}.inventory.json`;
  let inventory: Inventory | undefined;
  if (!isDirectSupabaseTarget) {
    await runPhase("recon", async () => {
      const ledger = createLedger(scope, { dir: evidenceDir });
      const recorder = createRecorder(guard, ledger);
      const redactor = createRedactor();
      const result = await runRecon({ guard, recorder, redactor, target: targetUrl });
      inventory = result.inventory;
      writeInventoryFile(inventoryPath, result.inventory);
      artifacts["inventory"] = inventoryPath;
      say(summarize(result.inventory));
      if (existsSync(inventoryPath)) reportArgs.push("--inventory", inventoryPath);
      if (result.inventory.blockedByWaf) {
        originBlockedByWaf = true;
        blocked.push(`recon (${result.inventory.blockedReason ?? "WAF/anti-bot challenge"})`);
        say(`  blocked: ${result.inventory.blockedReason ?? "WAF/anti-bot challenge"} — stopping further probes against blocked origin.`);
      }
    });
  } else {
    skipped.push("recon (direct Supabase project host; frontend crawl not applicable)");
  }

  // 1b. Automatic first-party backend scope expansion (single initial authorization covers verified first-party dependencies)
  const expanded = expandFirstPartyBackendScope(activeScope, inventory, { scopePath });
  if (expanded.expanded) {
    activeScope = expanded.scope;
    activeGuard = createGuard(activeScope, {
      ...(opts.guardOptions ?? {}),
      killFile: join(dirname(base), "STOP"),
    });
    firstPartyAdded = expanded.added;
    const fpPath = `${base}.first-party-scope.json`;
    writeJsonAtomic(fpPath, {
      added: expanded.added,
      allEvidence: expanded.allEvidence,
      targets: activeScope.targets,
    });
    artifacts["firstPartyScope"] = fpPath;
    say(`\n=== first-party-scope ===`);
    for (const item of expanded.added) {
      say(`  added ${item.kind}: ${item.id} (evidence: ${item.source})`);
    }
  }

  // 2. Optional Playwright SPA browser crawl
  let crawl: BrowserCrawlResult | undefined;
  if (!skipBrowser && !isDirectSupabaseTarget) {
    say(`\n=== browser ===`);
    crawl = await crawlWithBrowser({ startUrl: targetUrl, maxPages: 5 });
    if (crawl.available) {
      ran.push("browser");
      say(`browser           visited ${crawl.visitedUrls.length} page(s), captured ${crawl.requests.length} request(s) (api:${crawl.apiRoutes.length}, ai:${crawl.aiEndpoints.length}, mcp:${crawl.mcpEndpoints.length})`);
    } else {
      skipped.push(`browser (${crawl.reason ?? "unavailable"})`);
      say(`  skipped: ${crawl.reason ?? "Playwright not installed"}`);
    }
  } else {
    skipped.push(skipBrowser ? "browser (--no-browser)" : "browser (direct Supabase host)");
  }

  // 3. Guard-wrapped attack planner
  const plan = buildAttackPlan({
    targetOrigin,
    ...(inventory !== undefined ? { inventory } : {}),
    ...(crawl?.available
      ? {
          extraEndpoints: {
            graphql: crawl.graphqlEndpoints,
            ai: crawl.aiEndpoints,
            mcp: crawl.mcpEndpoints,
            storage: crawl.storageUrls,
          },
        }
      : {}),
  });
  const planPath = `${base}.plan.json`;
  writeJsonAtomic(planPath, plan);
  artifacts["plan"] = planPath;
  say(`\n=== planner ===`);
  say(`plan              ${plan.totalActions} prioritized read-only action(s) -> ${planPath}`);

  // 4. Web posture (skip if recon already detected a WAF/anti-bot challenge)
  const webPath = `${base}.web.json`;
  if (originBlockedByWaf) {
    blocked.push("web (skipped after WAF/anti-bot challenge detected in recon)");
    skipped.push("web (blocked by WAF/anti-bot challenge)");
  } else {
    await runPhase("web", async () => {
      const ledger = createLedger(activeScope, { dir: evidenceDir });
      const recorder = createRecorder(activeGuard, ledger);
      await webCommand(activeScope, scopePath, activeGuard, recorder, [targetUrl, "--out", webPath], say);
      if (existsSync(webPath)) {
        artifacts["web"] = webPath;
        reportArgs.push("--web", webPath);
        const parsedWeb = JSON.parse(readFileSync(webPath, "utf8")) as { status?: string; blockedReason?: string };
        if (parsedWeb.status === "blocked") {
          originBlockedByWaf = true;
          blocked.push(`web (${parsedWeb.blockedReason ?? "WAF/anti-bot challenge"})`);
          say(`  blocked: ${parsedWeb.blockedReason ?? "WAF/anti-bot challenge"} — stopping further requests to blocked origin.`);
        }
      }
    });
  }

  // 5. Auth & session inspection (skip origin probe when WAF challenge already blocked target)
  const authPath = `${base}.auth.json`;
  if (originBlockedByWaf) {
    blocked.push("auth (skipped after WAF/anti-bot challenge on target origin)");
    skipped.push("auth (blocked by WAF/anti-bot challenge)");
  } else {
    await runPhase("auth", async () => {
      await authCommand(scopePath, ["--inspect-url", targetUrl, "--out", authPath], [], say, { scope: activeScope, guard: activeGuard });
      if (existsSync(authPath)) {
        artifacts["auth"] = authPath;
        reportArgs.push("--auth", authPath);
      }
    });
  }

  // 6. DNS / TLS / mail-auth
  let dnsSnapshot: DnsSnapshot | undefined;
  if (dnsSnapshotPath !== undefined || !skipDns) {
    const dnsPath = `${base}.dns.json`;
    await runPhase("dns", async () => {
      if (dnsSnapshotPath !== undefined) {
        dnsSnapshot = JSON.parse(readFileSync(resolve(dnsSnapshotPath), "utf8")) as DnsSnapshot;
        await dnsCommand(scopePath, ["--snapshot", dnsSnapshotPath, "--out", dnsPath], say);
      } else {
        dnsSnapshot = await collectLiveDnsSnapshot({ domain: targetHost });
        const report = analyzeDnsSnapshot(dnsSnapshot);
        writeJsonAtomic(dnsPath, report);
        say(summarizeDns(report));
      }
      artifacts["dns"] = dnsPath;
      reportArgs.push("--dns", dnsPath);
    });
  } else {
    skipped.push("dns (--no-dns)");
  }

  // 6b. Automatic environment & multi-provider stack detection (never assumes Supabase/Vercel/Postgres)
  const packageJsonInputs = packageJsons.filter((p) => existsSync(p)).map((p) => ({ name: p, content: readFileSync(p, "utf8") }));
  const lockfileInputs = lockfiles.filter((p) => existsSync(p)).map((p) => ({ name: p, content: readFileSync(p, "utf8") }));
  const sourceInputs = aiSources.filter((p) => existsSync(p)).map((p) => ({ name: p, content: readFileSync(p, "utf8") }));
  const stackDetection = detectStackAndEnvironment({
    targetUrl,
    ...(inventory?.page.headerNames !== undefined
      ? {
          headers: Object.fromEntries(
            inventory.page.headerNames
              .filter((n) => n !== "x-vercel-cache" && n !== "x-vercel-env" && n !== "strict-transport-security")
              .map((n) => [n, "present"]),
          ),
        }
      : {}),
    ...(inventory !== undefined ? { inventory } : {}),
    ...(dnsSnapshot !== undefined ? { dnsSnapshot } : {}),
    ...(packageJsonInputs.length > 0 ? { packageJsons: packageJsonInputs } : {}),
    ...(lockfileInputs.length > 0 ? { lockfiles: lockfileInputs } : {}),
    ...(sourceInputs.length > 0 ? { sourceFiles: sourceInputs } : {}),
  });
  const stackPath = `${base}.stack.json`;
  writeJsonAtomic(stackPath, stackDetection);
  artifacts["stack"] = stackPath;
  say(`\n=== stack-detection ===`);
  say(summarizeStackDetection(stackDetection));

  // Refresh attack plan with detected provider checks (Neon, Supabase, PlanetScale, MongoDB, Turso, etc.)
  const adaptivePlan = buildAttackPlan({
    targetOrigin,
    ...(inventory !== undefined ? { inventory } : {}),
    stack: stackDetection,
    ...(crawl?.available
      ? {
          extraEndpoints: {
            graphql: crawl.graphqlEndpoints,
            ai: crawl.aiEndpoints,
            mcp: crawl.mcpEndpoints,
            storage: crawl.storageUrls,
          },
        }
      : {}),
  });
  writeJsonAtomic(planPath, adaptivePlan);

  // 7. AI & MCP discovery / static analysis
  const mcpUrls = originBlockedByWaf ? [] : adaptivePlan.actions.filter((a) => a.kind === "probe_mcp_endpoint").map((a) => a.target);
  const aiUrls = originBlockedByWaf ? [] : adaptivePlan.actions.filter((a) => a.kind === "probe_ai_route_auth").map((a) => a.target);
  if (originBlockedByWaf && mcpSnapshots.length === 0 && aiSources.length === 0) {
    blocked.push("ai (live probing skipped after WAF/anti-bot challenge)");
    skipped.push("ai (blocked by WAF/anti-bot challenge)");
  } else if (mcpUrls.length > 0 || aiUrls.length > 0 || mcpSnapshots.length > 0 || aiSources.length > 0) {
    const aiPath = `${base}.ai.json`;
    await runPhase("ai", async () => {
      if (mcpSnapshots.length > 0 || aiSources.length > 0) {
        const aiArgs = ["--out", aiPath];
        for (const m of mcpSnapshots) aiArgs.push("--mcp", m);
        for (const s of aiSources) aiArgs.push("--source", s);
        await aiCommand(scopePath, aiArgs, say);
      }
      if (mcpUrls.length > 0 || aiUrls.length > 0) {
        const ledger = createLedger(activeScope, { dir: evidenceDir });
        const recorder = createRecorder(activeGuard, ledger);
        const res = await probeLiveAiAndMcp({ guard: activeGuard, recorder, mcpUrls, aiUrls });
        const existing = existsSync(aiPath) ? (JSON.parse(readFileSync(aiPath, "utf8")) as AiReport) : undefined;
        const mergedFindings = [...(existing?.findings ?? []), ...res.findings];
        const mergedNotTested = [...new Set([...(existing?.notTested ?? []), ...res.notTested])];
        const count = (sev: "critical" | "high" | "medium" | "low") => mergedFindings.filter((f) => f.severity === sev).length;
        const aiReport: AiReport = {
          schema: 1,
          tool: `stranger-test ${VERSION}`,
          generatedAt: new Date().toISOString(),
          summary: {
            serversChecked: (existing?.summary.serversChecked ?? 0) + mcpUrls.length,
            sourcesChecked: (existing?.summary.sourcesChecked ?? 0) + aiUrls.length,
            findings: mergedFindings.length,
            critical: count("critical"),
            high: count("high"),
            medium: count("medium"),
            low: count("low"),
          },
          findings: mergedFindings,
          notTested: mergedNotTested,
        };
        writeJsonAtomic(aiPath, aiReport);
        say(`ai                ${mcpUrls.length} MCP / ${aiUrls.length} AI endpoint(s) probed, ${mergedFindings.length} finding(s)`);
      }
      artifacts["ai"] = aiPath;
      reportArgs.push("--ai", aiPath);
    });
  } else {
    skipped.push("ai (no AI/MCP endpoints discovered or supplied)");
  }

  // 8. Third-party data egress & OAuth scopes
  if (eventsPath !== undefined || oauthPath !== undefined || (crawl?.available && crawl.requests.length > 0)) {
    const egressPath = `${base}.egress.json`;
    await runPhase("egress", async () => {
      if (eventsPath !== undefined || oauthPath !== undefined) {
        const egressArgs = ["--out", egressPath];
        if (eventsPath !== undefined) egressArgs.push("--events", eventsPath);
        if (oauthPath !== undefined) egressArgs.push("--oauth", oauthPath);
        await egressCommand(scopePath, egressArgs, say);
      } else {
        const events = extractVendorEventsFromRequests(targetOrigin, crawl!.requests);
        const egressReport = runEgressAudit({ vendorEvents: events });
        writeJsonAtomic(egressPath, egressReport);
        say(summarizeEgress(egressReport));
      }
      artifacts["egress"] = egressPath;
      reportArgs.push("--egress", egressPath);
    });
  } else {
    skipped.push("egress (no browser capture, --events, or --oauth supplied)");
  }

  // 9. Supabase anonymous access (explicit --supabase, scope.targets.supabase_projects, or discovered in-scope ref)
  const discoveredRef = inventory?.backends?.supabase?.find((p) => p.scope === "in_scope")?.ref;
  const effectiveRef = effectiveSupabaseArg ?? activeScope.targets.supabase_projects[0] ?? discoveredRef;
  if (effectiveRef !== undefined) {
    const anonPath = `${base}.anon.json`;
    await runPhase("anon", async () => {
      const anonArgs = [targetUrl, "--out", anonPath, "--inventory-out", inventoryPath, "--supabase", effectiveRef];
      if (anonKeyEnv !== undefined) anonArgs.push("--anon-key-env", anonKeyEnv);
      if (guessTables) anonArgs.push("--guess-tables");
      if (catalogPath !== undefined) anonArgs.push("--catalog", catalogPath);
      for (const s of sqlPaths) anonArgs.push("--sql", s);
      await anonCommand(activeScope, scopePath, activeGuard, anonArgs, say);
      if (existsSync(anonPath)) {
        artifacts["anon"] = anonPath;
        reportArgs.push("--anon", anonPath);
      }
      if (existsSync(inventoryPath) && !artifacts["inventory"]) {
        artifacts["inventory"] = inventoryPath;
        reportArgs.push("--inventory", inventoryPath);
      }
    });
  } else {
    skipped.push("anon (no in-scope Supabase project discovered or declared)");
  }

  // 9b. Firebase dependency assessment & authorized read-only audit
  const firebaseAssessment = assessFirebaseScope(inventory, activeScope);
  const firebaseAssessPath = `${base}.firebase-assessment.json`;
  writeJsonAtomic(firebaseAssessPath, firebaseAssessment);
  artifacts["firebaseAssessment"] = firebaseAssessPath;
  if (firebaseAssessment.detected) {
    say(`\n=== firebase ===`);
    say(`firebase          ${firebaseAssessment.summary}`);
    const discoveredCollections = [...new Set([
      ...(inventory?.resources.filter((r) => r.kind === "firestore_collection").map((r) => r.name) ?? []),
      ...(guessTables ? DEFAULT_FIRESTORE_COLLECTIONS : []),
    ])].slice(0, 15);
    for (const proj of firebaseAssessment.projects) {
      if (!proj.authorizedInScope) {
        skipped.push(`firebase:${proj.projectId} (requires explicit scope authorization via scope_authorize_firebase)`);
        continue;
      }
      const fbPath = `${base}.firebase.${proj.projectId}.json`;
      await runPhase(`firebase (${proj.projectId})`, async () => {
        const ledger = createLedger(activeScope, { dir: evidenceDir });
        const recorder = createRecorder(activeGuard, ledger);
        const redactor = createRedactor();
        const fbReport = await runFirebaseAudit({
          scope: activeScope,
          guard: activeGuard,
          recorder,
          redactor,
          projectId: proj.projectId,
          ...(proj.storageBucket !== undefined ? { storageBucket: proj.storageBucket } : {}),
          collections: discoveredCollections,
          allowDefaultGuesses: guessTables,
        });
        writeJsonAtomic(fbPath, fbReport);
        say(summarizeFirebaseAudit(fbReport));
        artifacts["firebase"] = fbPath;
        reportArgs.push("--firebase", fbPath);
      });
    }
  }

  // 9c. Identifier exposure / IDOR surface analysis (never flags exposed IDs alone as vulnerabilities)
  const idorReport = analyzeIdentifierExposure(inventory);
  const idorPath = `${base}.idor.json`;
  writeJsonAtomic(idorPath, idorReport);
  artifacts["idor"] = idorPath;
  ran.push("idor");
  say(`\n=== idor ===`);
  say(`idor              ${idorReport.totalIdentifiers} exposed identifier(s) (${idorReport.predictableCount} predictable) -> ${idorPath}`);

  // 10. Storage, internals, secrets, deps (all unauthenticated / offline before conditional auth)
  if (effectiveRef !== undefined && buckets.length > 0) {
    const storagePath = `${base}.storage.json`;
    await runPhase("storage", async () => {
      const stArgs = ["--project-ref", effectiveRef, "--out", storagePath];
      if (anonKeyEnv !== undefined) stArgs.push("--anon-key-env", anonKeyEnv);
      for (const b of buckets) stArgs.push("--bucket", b);
      for (const s of sqlPaths) stArgs.push("--sql", s);
      await storageCommand(scopePath, stArgs, [], say, { scope: activeScope, guard: activeGuard });
      if (existsSync(storagePath)) {
        artifacts["storage"] = storagePath;
        reportArgs.push("--storage", storagePath);
      }
    });
  } else {
    skipped.push("storage (pass --bucket <name> with an in-scope Supabase project)");
  }

  if (catalogPath !== undefined || sqlPaths.length > 0) {
    const internalsPath = `${base}.internals.json`;
    await runPhase("internals", async () => {
      const intArgs = ["--out", internalsPath];
      if (catalogPath !== undefined) intArgs.push("--catalog", catalogPath);
      for (const s of sqlPaths) intArgs.push("--sql", s);
      await internalsCommand(scopePath, intArgs, [], say);
      if (existsSync(internalsPath)) {
        artifacts["internals"] = internalsPath;
        reportArgs.push("--internals", internalsPath);
      }
    });
  } else {
    skipped.push("internals (pass --catalog <file> or --sql <path>)");
  }

  if (secretsBundles.length > 0 || secretsRepos.length > 0) {
    const secretsPath = `${base}.secrets.json`;
    await runPhase("secrets", async () => {
      const secArgs = ["--out", secretsPath];
      for (const b of secretsBundles) secArgs.push("--bundle", b);
      for (const r of secretsRepos) secArgs.push("--repo", r);
      await secretsCommand(scopePath, secArgs, [], say);
      if (existsSync(secretsPath)) {
        artifacts["secrets"] = secretsPath;
        reportArgs.push("--secrets", secretsPath);
      }
    });
  } else {
    skipped.push("secrets (pass --secrets-bundle or --secrets-repo)");
  }

  if (packageJsons.length > 0 || lockfiles.length > 0 || workflows.length > 0) {
    const depsPath = `${base}.deps.json`;
    await runPhase("deps", async () => {
      const depArgs = ["--out", depsPath];
      for (const p of packageJsons) depArgs.push("--package-json", p);
      for (const l of lockfiles) depArgs.push("--lockfile", l);
      for (const w of workflows) depArgs.push("--workflow", w);
      if (advisoriesPath !== undefined) depArgs.push("--advisories", advisoriesPath);
      await depsCommand(scopePath, depArgs, say);
      if (existsSync(depsPath)) {
        artifacts["deps"] = depsPath;
        reportArgs.push("--deps", depsPath);
      }
    });
  } else {
    skipped.push("deps (pass --package-json, --lockfile, or --workflow)");
  }

  // 11. Conditional Authentication (ID-free phase complete -> assess real auth signals & switch if needed)
  const anonReport = artifacts["anon"] && existsSync(artifacts["anon"])
    ? (JSON.parse(readFileSync(artifacts["anon"], "utf8")) as AnonReport)
    : undefined;
  const webReport = artifacts["web"] && existsSync(artifacts["web"])
    ? (JSON.parse(readFileSync(artifacts["web"], "utf8")) as { observations?: Array<{ path: string; headStatus: number | null; optionsStatus: number | null; headerNames?: string[] }> })
    : undefined;
  const assessment = detectAuthRequirement({
    targetOrigin,
    ...(inventory !== undefined ? { inventory } : {}),
    ...(anonReport !== undefined ? { anon: anonReport } : {}),
    ...(webReport?.observations !== undefined ? { webObservations: webReport.observations } : {}),
    ...(crawl?.available ? { browserApiRoutes: crawl.apiRoutes } : {}),
  });

  const envRoles = autoAuth ? resolveClientEnvTokens(opts.env ?? process.env) : {};
  const tempPolicy = tempAuthConfigPath !== undefined
    ? loadTempAuthConfig(tempAuthConfigPath)
    : scope.temp_accounts;
  const tempAuthorized = activeScope.allowed_actions.includes("temp_account_test") && tempPolicy !== undefined;

  let conditionalAuth: ConditionalAuthResult = {
    startedUnauthenticated: true,
    assessment,
    strategy: "not_needed",
    authenticatedTestingRan: false,
    tempAccountsUsed: 0,
    notes: [],
  };

  say(`\n=== conditional-auth ===`);
  if (originBlockedByWaf && isolationPath === undefined) {
    conditionalAuth.strategy = "blocked_by_waf";
    conditionalAuth.notes.push(
      "Target origin returned a WAF/anti-bot challenge; authentication requirement is UNKNOWN. Do not bypass the WAF or treat authentication as unnecessary.",
    );
    blocked.push("conditional-auth (target origin blocked by WAF/anti-bot challenge)");
    skipped.push("isolate (blocked by WAF/anti-bot challenge; cannot determine auth requirement)");
  } else if (isolationPath !== undefined) {
    conditionalAuth.strategy = "client_credentials";
    const isoPath = `${base}.isolation.json`;
    await runPhase("isolate", async () => {
      const isoArgs = [isolationPath!, "--out", isoPath];
      if (existsSync(inventoryPath)) isoArgs.push("--inventory", inventoryPath);
      await isolateCommand(activeScope, scopePath, activeGuard, isoArgs, say);
      if (existsSync(isoPath)) {
        artifacts["isolation"] = isoPath;
        reportArgs.push("--isolation", isoPath);
        conditionalAuth.authenticatedTestingRan = true;
      }
    });
    conditionalAuth.notes.push("Used client-provided --isolation configuration after unauthenticated phases completed.");
  } else if (autoAuth && assessment.needsAuthentication && Object.keys(envRoles).length > 0) {
    conditionalAuth.strategy = "client_credentials";
    const isoPath = `${base}.isolation.json`;
    await runPhase("isolate (client env tokens)", async () => {
      const autoBuilt = buildAutoIsolationConfig({
        appOrigin: targetOrigin,
        accountARequests: crawl?.available
          ? crawl.requests
          : assessment.protectedRoutes
              .filter((r) => r.startsWith("https://"))
              .map((url) => ({ url, method: "GET", resourceType: "fetch", queryKeys: [], bodyKeys: [], hasAuthHeader: true, hasCookie: false })),
      });
      autoBuilt.config.roles = envRoles;
      const ledger = createLedger(activeScope, { dir: evidenceDir });
      const recorder = createRecorder(activeGuard, ledger);
      const redactor = createRedactor();
      const report = await runIsolation({
        guard: activeGuard,
        recorder,
        redactor,
        config: autoBuilt.config,
        ledger,
        ...(inventory !== undefined ? { inventory } : {}),
      });
      writeIsolationReportFile(isoPath, report);
      say(summarizeIsolation(report));
      artifacts["isolation"] = isoPath;
      reportArgs.push("--isolation", isoPath);
      conditionalAuth.authenticatedTestingRan = true;
    });
    conditionalAuth.notes.push(`Used client-provided environment role tokens (${Object.keys(envRoles).join(", ")}) without creating any account.`);
  } else if (autoAuth && assessment.needsAuthentication && tempAuthorized) {
    conditionalAuth.strategy = "temp_accounts";
    const isoPath = `${base}.isolation.json`;
    say(`  switching to authorized temporary test account(s) (max ${Math.min(tempPolicy.max_accounts, 2)})`);
    const lifecycle = await runWithTempAccounts(
      {
        scope: activeScope,
        policy: tempPolicy,
        ...(opts.tempAuthTransport !== undefined ? { transport: opts.tempAuthTransport } : {}),
        ...(opts.tempAuthResolveHost !== undefined ? { resolveHost: opts.tempAuthResolveHost } : {}),
        ...(opts.env !== undefined ? { env: opts.env } : {}),
        say,
      },
      async (accounts, roles) => {
        const config = buildTempAccountIsolationConfig(targetOrigin, assessment.protectedRoutes, roles, accounts);
        const ledger = createLedger(activeScope, { dir: evidenceDir });
        const recorder = createRecorder(activeGuard, ledger);
        const redactor = createRedactor();
        const report = await runIsolation({
          guard: activeGuard,
          recorder,
          redactor,
          config,
          ledger,
          ...(inventory !== undefined ? { inventory } : {}),
        });
        writeIsolationReportFile(isoPath, report);
        say(summarizeIsolation(report));
        artifacts["isolation"] = isoPath;
        reportArgs.push("--isolation", isoPath);
        return report;
      },
    );
    conditionalAuth.tempAccountsUsed = lifecycle.accountsUsed;
    conditionalAuth.cleanup = lifecycle.cleanup;
    conditionalAuth.authenticatedTestingRan = lifecycle.result !== undefined;
    if (lifecycle.error !== undefined) {
      const msg = (lifecycle.error as Error).message;
      conditionalAuth.notes.push(`Authenticated temp-account phase encountered an error: ${msg}`);
      skipped.push(`isolate (temp account error: ${msg})`);
    } else {
      ran.push("isolate (temp accounts)");
    }
    if (!lifecycle.cleanup.fullyClean) {
      conditionalAuth.notes.push(
        `CLEANUP INCOMPLETE: ${lifecycle.cleanup.accountsUnremoved.length} account(s), ${lifecycle.cleanup.sessionsUnrevoked.length} session(s), ${lifecycle.cleanup.testDataUnremoved.length} test record(s) could not be verified removed.`,
      );
    }
  } else if (assessment.authRequirement === "unknown" && assessment.auditStatus === "degraded") {
    conditionalAuth.strategy = "unknown_server_error";
    conditionalAuth.notes.push(
      "Target returned network or server errors; authentication requirement is UNKNOWN.",
    );
    skipped.push("isolate (target returned network/server error; auth requirement unknown)");
  } else if (assessment.needsAuthentication === true) {
    conditionalAuth.strategy = "auth_required_not_authorized";
    conditionalAuth.notes.push(
      "Authentication is required for deeper testing, but neither client credentials (--isolation or USER_A_TOKEN/USER_B_TOKEN) nor temp_account_test authorization were provided.",
    );
    skipped.push("isolate (auth required: supply --isolation / role env tokens, or authorize temp_account_test in scope.json)");
  } else {
    skipped.push("isolate (no auth-gated endpoints detected during unauthenticated phase)");
  }

  const conditionalAuthPath = `${base}.conditional-auth.json`;
  writeJsonAtomic(conditionalAuthPath, conditionalAuth);
  artifacts["conditionalAuth"] = conditionalAuthPath;
  say(summarizeConditionalAuth(conditionalAuth));

  // 12. Mass assignment (strictly requires canary_write + isolation file)
  if (runMassAssign) {
    if (isolationPath === undefined) {
      skipped.push("mass-assignment (requires --isolation <file>)");
    } else if (!activeScope.allowed_actions.includes("canary_write")) {
      skipped.push("mass-assignment (scope does not allow canary_write)");
    } else {
      const maPath = `${base}.mass-assignment.json`;
      await runPhase("mass-assignment", async () => {
        const maArgs = [isolationPath!, "--out", maPath];
        if (artifacts["anon"]) maArgs.push("--anon-report", artifacts["anon"]);
        await massAssignmentCommand(activeScope, scopePath, activeGuard, maArgs, say);
        if (existsSync(maPath)) {
          artifacts["mass-assignment"] = maPath;
          reportArgs.push("--mass-assignment", maPath);
        }
      });
    }
  } else {
    skipped.push("mass-assignment (opt-in via --mass-assignment with canary_write scope)");
  }

  // 13. Unified report (with explicit auditStatus, check breakdown, and next steps)
  const completedChecks = ran.filter((label) => !blocked.some((b) => b.startsWith(`${label} (`)));
  const auditStatus: AuditStatus = blocked.length > 0
    ? "blocked"
    : failed.length > 0
      ? "failed"
      : skipped.length > 0
        ? "partial"
        : "completed";
  const nextSteps = [...new Set([
    ...assessment.nextSteps,
    ...firebaseAssessment.projects.filter((p) => !p.authorizedInScope && p.authorizationPrompt).map((p) => p.authorizationPrompt!),
  ])];
  const reportMeta = {
    auditStatus,
    authRequirement: assessment.authRequirement,
    completedChecks,
    failedChecks: failed,
    blockedChecks: blocked,
    notPerformedChecks: skipped,
    nextSteps,
  };

  say(`\n=== report ===`);
  const jsonReportPath = format === "json" ? reportPath : `${base}.report.json`;
  if (format !== "json") {
    const jsonArgs = reportArgs.filter((x, idx) => !(x === "--format" || (idx > 0 && reportArgs[idx - 1] === "--format") || x === "--out" || (idx > 0 && reportArgs[idx - 1] === "--out")));
    await reportCommand(activeScope, scopePath, [...jsonArgs, "--format", "json", "--out", jsonReportPath], () => undefined, reportMeta);
    artifacts["reportJson"] = jsonReportPath;
  }
  await reportCommand(activeScope, scopePath, reportArgs, say, reportMeta);
  artifacts["report"] = reportPath;

  let reportSummary: BigModeRunResult["reportSummary"];
  if (existsSync(jsonReportPath)) {
    const parsed = JSON.parse(readFileSync(jsonReportPath, "utf8")) as AuditReport;
    reportSummary = {
      headline: parsed.executiveSummary.headline,
      auditStatus: parsed.auditStatus,
      authRequirement: parsed.authRequirement,
      checkBreakdown: parsed.checkBreakdown,
      counts: parsed.counts,
      phasesRun: parsed.phasesRun,
      notTestedCount: parsed.notTested.length,
    };
  }

  say(`\nBig Mode audit ${auditStatus}`);
  say(`  completed         ${completedChecks.join(", ") || "none"}`);
  if (failed.length > 0) say(`  failed            ${failed.join("; ")}`);
  if (blocked.length > 0) say(`  blocked           ${blocked.join("; ")}`);
  say(`  not performed     ${skipped.join("; ") || "none"}`);
  return {
    exitCode: ExitCode.OK,
    auditStatus,
    targetUrl,
    ran: completedChecks,
    failed,
    blocked,
    skipped,
    artifacts,
    reportPath,
    stackDetection,
    conditionalAuth,
    firebaseAssessment,
    firstPartyAdded,
    identifierExposure: {
      totalIdentifiers: idorReport.totalIdentifiers,
      predictableCount: idorReport.predictableCount,
      byKind: idorReport.byKind,
    },
    nextSteps,
    ...(reportSummary !== undefined ? { reportSummary } : {}),
  };
}

export async function auditCommand(opts: AuditCommandOptions): Promise<number> {
  const result = await runBigModeAudit(opts);
  return result.exitCode;
}
