import { existsSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { buildAttackPlan } from "../agent/planner.js";
import { aiCommand } from "../ai/command.js";
import { probeLiveAiAndMcp } from "../ai/live.js";
import type { AiReport } from "../ai/types.js";
import { anonCommand } from "../anon/command.js";
import { authCommand } from "../auth/command.js";
import { crawlWithBrowser, type BrowserCrawlResult } from "../browser/crawler.js";
import { depsCommand } from "../deps/command.js";
import { analyzeDnsSnapshot, summarizeDns } from "../dns/checks.js";
import { dnsCommand } from "../dns/command.js";
import { collectLiveDnsSnapshot } from "../dns/live.js";
import { runEgressAudit, summarizeEgress } from "../egress/checks.js";
import { egressCommand } from "../egress/command.js";
import { extractVendorEventsFromRequests } from "../egress/capture.js";
import { ExitCode, OutOfScopeError, StrangerTestError, UsageError } from "../errors.js";
import type { Guard } from "../guard.js";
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
import type { AuditReport } from "../report/types.js";
import type { Scope } from "../scope.js";
import { secretsCommand } from "../secrets/command.js";
import { isUrlInScope } from "../security/auth-context.js";
import { storageCommand } from "../storage/command.js";
import { VERSION } from "../version.js";
import { webCommand } from "../web/command.js";

export const AUDIT_USAGE = `  stranger-test audit <scope.json> [--target <https-url>] [--supabase <ref>] [--anon-key-env NAME]
                                   [--isolation <file>] [--mass-assignment] [--catalog <file>] [--sql <path>]...
                                   [--bucket <name>]... [--guess-tables] [--no-browser] [--no-dns]
                                   [--secrets-bundle <path>]... [--secrets-repo <path>]...
                                   [--package-json <f>]... [--lockfile <f>]... [--workflow <f>]... [--advisories <f>]
                                   [--dns-snapshot <f>] [--mcp-snapshot <f>]... [--ai-source <f>]...
                                   [--events <f>] [--oauth <f>]
                                   [--format html|md|json] [--out <file>]`;

export const AUDIT_DESCRIPTION = `audit     Big Mode (only supported audit mode): verified end-to-end security audit backed by a real scope.json.
          Auto-chains recon, optional Playwright crawl, guard-wrapped planner, web headers/CORS, auth cookies/cache,
          live DNS/TLS (or snapshot), AI/MCP discovery/static checks, egress/OAuth analysis, anon (including validated
          env publishable key for Supabase), isolate (--isolation), mass-assignment (--mass-assignment + canary_write),
          storage (--bucket), internals (--catalog/--sql), secrets, deps, and builds one unified redacted report.`;

export interface AuditCommandOptions {
  scope: Scope;
  scopePath: string;
  guard: Guard;
  targetUrl: string;
  supabaseRef?: string;
  args: string[];
  say?: (line: string) => void;
}

export interface BigModeRunResult {
  exitCode: number;
  targetUrl: string;
  ran: string[];
  skipped: string[];
  artifacts: Record<string, string>;
  reportPath: string;
  reportSummary?: {
    headline: string;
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
  const ownerTerms = [scope.authorization.owner_name, scope.emergency_contact.name];
  const targetOrigin = new URL(targetUrl).origin;
  const targetHost = new URL(targetUrl).hostname.toLowerCase();
  const reportPath = outPath ?? `${base}.report.${format}`;
  const reportArgs: string[] = ["--format", format, "--out", reportPath];

  const ran: string[] = [];
  const skipped: string[] = [];
  const artifacts: Record<string, string> = {};

  const runPhase = async (label: string, fn: () => Promise<void>): Promise<void> => {
    say(`\n=== ${label} ===`);
    try {
      await fn();
      ran.push(label);
    } catch (e) {
      if (e instanceof ReconAbort) {
        say(`  stopped (${e.code}): ${e.message}`);
        skipped.push(`${label} (aborted: ${e.code})`);
        return;
      }
      if (e instanceof StrangerTestError) {
        say(`  skipped (${e.code}): ${e.message}`);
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
      const redactor = createRedactor({ extraTerms: ownerTerms });
      const result = await runRecon({ guard, recorder, redactor, target: targetUrl });
      inventory = result.inventory;
      writeInventoryFile(inventoryPath, result.inventory);
      artifacts["inventory"] = inventoryPath;
      say(summarize(result.inventory));
      if (existsSync(inventoryPath)) reportArgs.push("--inventory", inventoryPath);
    });
  } else {
    skipped.push("recon (direct Supabase project host; frontend crawl not applicable)");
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

  // 4. Web posture
  const webPath = `${base}.web.json`;
  await runPhase("web", async () => {
    const ledger = createLedger(scope, { dir: evidenceDir });
    const recorder = createRecorder(guard, ledger);
    await webCommand(scope, scopePath, guard, recorder, [targetUrl, "--out", webPath], say);
    if (existsSync(webPath)) {
      artifacts["web"] = webPath;
      reportArgs.push("--web", webPath);
    }
  });

  // 5. Auth & session inspection
  const authPath = `${base}.auth.json`;
  await runPhase("auth", async () => {
    await authCommand(scopePath, ["--inspect-url", targetUrl, "--out", authPath], ownerTerms, say, { scope, guard });
    if (existsSync(authPath)) {
      artifacts["auth"] = authPath;
      reportArgs.push("--auth", authPath);
    }
  });

  // 6. DNS / TLS / mail-auth
  if (dnsSnapshotPath !== undefined || !skipDns) {
    const dnsPath = `${base}.dns.json`;
    await runPhase("dns", async () => {
      if (dnsSnapshotPath !== undefined) {
        await dnsCommand(scopePath, ["--snapshot", dnsSnapshotPath, "--out", dnsPath], say);
      } else {
        const snapshot = await collectLiveDnsSnapshot({ domain: targetHost });
        const report = analyzeDnsSnapshot(snapshot);
        writeJsonAtomic(dnsPath, report);
        say(summarizeDns(report));
      }
      artifacts["dns"] = dnsPath;
      reportArgs.push("--dns", dnsPath);
    });
  } else {
    skipped.push("dns (--no-dns)");
  }

  // 7. AI & MCP discovery / static analysis
  const mcpUrls = plan.actions.filter((a) => a.kind === "probe_mcp_endpoint").map((a) => a.target);
  const aiUrls = plan.actions.filter((a) => a.kind === "probe_ai_route_auth").map((a) => a.target);
  if (mcpUrls.length > 0 || aiUrls.length > 0 || mcpSnapshots.length > 0 || aiSources.length > 0) {
    const aiPath = `${base}.ai.json`;
    await runPhase("ai", async () => {
      if (mcpSnapshots.length > 0 || aiSources.length > 0) {
        const aiArgs = ["--out", aiPath];
        for (const m of mcpSnapshots) aiArgs.push("--mcp", m);
        for (const s of aiSources) aiArgs.push("--source", s);
        await aiCommand(scopePath, aiArgs, say);
      }
      if (mcpUrls.length > 0 || aiUrls.length > 0) {
        const ledger = createLedger(scope, { dir: evidenceDir });
        const recorder = createRecorder(guard, ledger);
        const res = await probeLiveAiAndMcp({ guard, recorder, mcpUrls, aiUrls });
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
  const effectiveRef = effectiveSupabaseArg ?? scope.targets.supabase_projects[0] ?? discoveredRef;
  if (effectiveRef !== undefined) {
    const anonPath = `${base}.anon.json`;
    await runPhase("anon", async () => {
      const anonArgs = [targetUrl, "--out", anonPath, "--inventory-out", inventoryPath, "--supabase", effectiveRef];
      if (anonKeyEnv !== undefined) anonArgs.push("--anon-key-env", anonKeyEnv);
      if (guessTables) anonArgs.push("--guess-tables");
      if (catalogPath !== undefined) anonArgs.push("--catalog", catalogPath);
      for (const s of sqlPaths) anonArgs.push("--sql", s);
      await anonCommand(scope, scopePath, guard, anonArgs, say);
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

  // 10. Two-account isolation
  if (isolationPath !== undefined) {
    const isoPath = `${base}.isolation.json`;
    await runPhase("isolate", async () => {
      const isoArgs = [isolationPath!, "--out", isoPath];
      if (existsSync(inventoryPath)) isoArgs.push("--inventory", inventoryPath);
      await isolateCommand(scope, scopePath, guard, isoArgs, say);
      if (existsSync(isoPath)) {
        artifacts["isolation"] = isoPath;
        reportArgs.push("--isolation", isoPath);
      }
    });
  } else {
    skipped.push("isolate (pass --isolation <file>)");
  }

  // 11. Mass assignment (strictly requires canary_write + isolation file)
  if (runMassAssign) {
    if (isolationPath === undefined) {
      skipped.push("mass-assignment (requires --isolation <file>)");
    } else if (!scope.allowed_actions.includes("canary_write")) {
      skipped.push("mass-assignment (scope does not allow canary_write)");
    } else {
      const maPath = `${base}.mass-assignment.json`;
      await runPhase("mass-assignment", async () => {
        const maArgs = [isolationPath!, "--out", maPath];
        if (artifacts["anon"]) maArgs.push("--anon-report", artifacts["anon"]);
        await massAssignmentCommand(scope, scopePath, guard, maArgs, say);
        if (existsSync(maPath)) {
          artifacts["mass-assignment"] = maPath;
          reportArgs.push("--mass-assignment", maPath);
        }
      });
    }
  } else {
    skipped.push("mass-assignment (opt-in via --mass-assignment with canary_write scope)");
  }

  // 12. Storage exposure
  if (effectiveRef !== undefined && buckets.length > 0) {
    const storagePath = `${base}.storage.json`;
    await runPhase("storage", async () => {
      const stArgs = ["--project-ref", effectiveRef, "--out", storagePath];
      if (anonKeyEnv !== undefined) stArgs.push("--anon-key-env", anonKeyEnv);
      for (const b of buckets) stArgs.push("--bucket", b);
      for (const s of sqlPaths) stArgs.push("--sql", s);
      await storageCommand(scopePath, stArgs, ownerTerms, say, { scope, guard });
      if (existsSync(storagePath)) {
        artifacts["storage"] = storagePath;
        reportArgs.push("--storage", storagePath);
      }
    });
  } else {
    skipped.push("storage (pass --bucket <name> with an in-scope Supabase project)");
  }

  // 13. Database internals
  if (catalogPath !== undefined || sqlPaths.length > 0) {
    const internalsPath = `${base}.internals.json`;
    await runPhase("internals", async () => {
      const intArgs = ["--out", internalsPath];
      if (catalogPath !== undefined) intArgs.push("--catalog", catalogPath);
      for (const s of sqlPaths) intArgs.push("--sql", s);
      await internalsCommand(scopePath, intArgs, ownerTerms, say);
      if (existsSync(internalsPath)) {
        artifacts["internals"] = internalsPath;
        reportArgs.push("--internals", internalsPath);
      }
    });
  } else {
    skipped.push("internals (pass --catalog <file> or --sql <path>)");
  }

  // 14. Secrets & agent-config exposure
  if (secretsBundles.length > 0 || secretsRepos.length > 0) {
    const secretsPath = `${base}.secrets.json`;
    await runPhase("secrets", async () => {
      const secArgs = ["--out", secretsPath];
      for (const b of secretsBundles) secArgs.push("--bundle", b);
      for (const r of secretsRepos) secArgs.push("--repo", r);
      await secretsCommand(scopePath, secArgs, ownerTerms, say);
      if (existsSync(secretsPath)) {
        artifacts["secrets"] = secretsPath;
        reportArgs.push("--secrets", secretsPath);
      }
    });
  } else {
    skipped.push("secrets (pass --secrets-bundle or --secrets-repo)");
  }

  // 15. Dependencies / supply chain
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

  // 16. Unified report (with chained key + DB Critical correlation)
  say(`\n=== report ===`);
  const jsonReportPath = format === "json" ? reportPath : `${base}.report.json`;
  if (format !== "json") {
    const jsonArgs = reportArgs.filter((x, idx) => !(x === "--format" || (idx > 0 && reportArgs[idx - 1] === "--format") || x === "--out" || (idx > 0 && reportArgs[idx - 1] === "--out")));
    await reportCommand(scope, scopePath, [...jsonArgs, "--format", "json", "--out", jsonReportPath], () => undefined);
    artifacts["reportJson"] = jsonReportPath;
  }
  await reportCommand(scope, scopePath, reportArgs, say);
  artifacts["report"] = reportPath;

  let reportSummary: BigModeRunResult["reportSummary"];
  if (existsSync(jsonReportPath)) {
    const parsed = JSON.parse(readFileSync(jsonReportPath, "utf8")) as AuditReport;
    reportSummary = {
      headline: parsed.executiveSummary.headline,
      counts: parsed.counts,
      phasesRun: parsed.phasesRun,
      notTestedCount: parsed.notTested.length,
    };
  }

  say(`\nBig Mode audit complete`);
  say(`  ran               ${ran.join(", ") || "none"}`);
  say(`  skipped           ${skipped.join("; ")}`);
  return {
    exitCode: ExitCode.OK,
    targetUrl,
    ran,
    skipped,
    artifacts,
    reportPath,
    ...(reportSummary !== undefined ? { reportSummary } : {}),
  };
}

export async function auditCommand(opts: AuditCommandOptions): Promise<number> {
  const result = await runBigModeAudit(opts);
  return result.exitCode;
}
