import { existsSync, renameSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { buildAttackPlan } from "../agent/planner.js";
import { probeLiveAiAndMcp } from "../ai/live.js";
import type { AiReport } from "../ai/types.js";
import { anonCommand } from "../anon/command.js";
import { authCommand } from "../auth/command.js";
import { crawlWithBrowser, type BrowserCrawlResult } from "../browser/crawler.js";
import { analyzeDnsSnapshot, summarizeDns } from "../dns/checks.js";
import { collectLiveDnsSnapshot } from "../dns/live.js";
import { runEgressAudit, summarizeEgress } from "../egress/checks.js";
import { extractVendorEventsFromRequests } from "../egress/capture.js";
import { ExitCode, StrangerTestError, UsageError } from "../errors.js";
import type { Guard } from "../guard.js";
import { internalsCommand } from "../internals/command.js";
import { isolateCommand } from "../isolation/command.js";
import { createLedger } from "../ledger.js";
import { createRecorder } from "../recorder.js";
import { createRedactor } from "../redact.js";
import { ReconAbort } from "../recon/fetcher.js";
import { summarize, writeInventoryFile, type Inventory } from "../recon/inventory.js";
import { runRecon } from "../recon/recon.js";
import { reportCommand } from "../report/command.js";
import type { Scope } from "../scope.js";
import { storageCommand } from "../storage/command.js";
import { VERSION } from "../version.js";
import { webCommand } from "../web/command.js";

export const AUDIT_USAGE = `  stranger-test audit <https-url> [--supabase <ref>] [--isolation <file>] [--catalog <file>] [--sql <path>]
                                  [--bucket <name>]... [--guess-tables] [--no-browser] [--no-dns]
                                  [--format html|md|json] [--out <file>]`;

export const AUDIT_DESCRIPTION = `audit     One-command leak audit (before login + after login). No owner/contract fields required.
          Auto-chains recon, optional Playwright crawl, guard-wrapped planner, live DNS/TLS, web headers/CORS,
          auth cookies/cache, AI/MCP discovery, egress analysis, anon (if Supabase found or passed),
          isolate (--isolation), storage (--bucket), internals (--catalog/--sql), and builds one unified report.
          Excludes GitHub/repo and payment tests.`;

export interface AuditCommandOptions {
  scope: Scope;
  scopePath: string;
  guard: Guard;
  targetUrl: string;
  supabaseRef?: string;
  args: string[];
  say?: (line: string) => void;
}

function writeJsonAtomic(path: string, data: unknown): void {
  const tmp = `${path}.${process.pid}.tmp`;
  writeFileSync(tmp, `${JSON.stringify(data, null, 2)}\n`, { mode: 0o600 });
  renameSync(tmp, path);
}

export async function auditCommand(opts: AuditCommandOptions): Promise<number> {
  const { scope, scopePath, guard, targetUrl, supabaseRef } = opts;
  const say = opts.say ?? ((line: string) => void process.stdout.write(`${line}\n`));

  let isolationPath: string | undefined;
  let catalogPath: string | undefined;
  const sqlPaths: string[] = [];
  const buckets: string[] = [];
  let guessTables = false;
  let skipBrowser = false;
  let skipDns = false;
  let format: "html" | "md" | "json" = "html";
  let outPath: string | undefined;

  for (let i = 0; i < opts.args.length; i++) {
    const f = opts.args[i]!;
    if (f === "--supabase") {
      i++;
    } else if (f === "--isolation") {
      isolationPath = opts.args[++i];
      if (!isolationPath) throw new UsageError("--isolation needs a JSON file path");
    } else if (f === "--catalog") {
      catalogPath = opts.args[++i];
      if (!catalogPath) throw new UsageError("--catalog needs a JSON file path");
    } else if (f === "--sql") {
      const p = opts.args[++i];
      if (!p) throw new UsageError("--sql needs a file or directory path");
      sqlPaths.push(p);
    } else if (f === "--bucket") {
      const b = opts.args[++i];
      if (!b) throw new UsageError("--bucket needs a bucket name");
      buckets.push(b);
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
      const p = opts.args[++i];
      if (!p) throw new UsageError("--out needs a file path");
      outPath = resolve(p);
    } else {
      throw new UsageError(`unknown option for audit: ${f}`);
    }
  }

  const base = resolve(scopePath);
  const evidenceDir = `${base}.evidence`;
  const ownerTerms = [scope.authorization.owner_name, scope.emergency_contact.name];
  const targetOrigin = new URL(targetUrl).origin;
  const targetHost = new URL(targetUrl).hostname.toLowerCase();
  const reportArgs: string[] = ["--format", format];
  if (outPath) reportArgs.push("--out", outPath);

  const ran: string[] = [];
  const skipped: string[] = [];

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

  // 1. Before-login: Recon
  const inventoryPath = `${base}.inventory.json`;
  let inventory: Inventory | undefined;
  await runPhase("recon", async () => {
    const ledger = createLedger(scope, { dir: evidenceDir });
    const recorder = createRecorder(guard, ledger);
    const redactor = createRedactor({ extraTerms: ownerTerms });
    const result = await runRecon({ guard, recorder, redactor, target: targetUrl });
    inventory = result.inventory;
    writeInventoryFile(inventoryPath, result.inventory);
    say(summarize(result.inventory));
    if (existsSync(inventoryPath)) reportArgs.push("--inventory", inventoryPath);
  });

  // 2. Optional Playwright SPA browser crawl (captures live XHR/API/AI/MCP/egress)
  let crawl: BrowserCrawlResult | undefined;
  if (!skipBrowser) {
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
    skipped.push("browser (--no-browser)");
  }

  // 3. Guard-wrapped attack planner (auto-chains discovered signals)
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
  say(`\n=== planner ===`);
  say(`plan              ${plan.totalActions} prioritized read-only action(s) -> ${planPath}`);

  // 4. Before-login: Web posture (headers, CORS, cookie flags, banners)
  const webPath = `${base}.web.json`;
  await runPhase("web", async () => {
    const ledger = createLedger(scope, { dir: evidenceDir });
    const recorder = createRecorder(guard, ledger);
    await webCommand(scope, scopePath, guard, recorder, [targetUrl, "--out", webPath], say);
    if (existsSync(webPath)) reportArgs.push("--web", webPath);
  });

  // 5. Before-login: Auth & session live inspection
  const authPath = `${base}.auth.json`;
  await runPhase("auth", async () => {
    await authCommand(scopePath, ["--inspect-url", targetUrl, "--out", authPath], ownerTerms, say, { scope, guard });
    if (existsSync(authPath)) reportArgs.push("--auth", authPath);
  });

  // 6. Live DNS / TLS / mail-auth check
  if (!skipDns) {
    const dnsPath = `${base}.dns.json`;
    await runPhase("dns", async () => {
      const snapshot = await collectLiveDnsSnapshot({ domain: targetHost });
      const report = analyzeDnsSnapshot(snapshot);
      writeJsonAtomic(dnsPath, report);
      say(summarizeDns(report));
      reportArgs.push("--dns", dnsPath);
    });
  } else {
    skipped.push("dns (--no-dns)");
  }

  // 7. Live AI/MCP discovery probe (for endpoints planned from recon/browser)
  const mcpUrls = plan.actions.filter((a) => a.kind === "probe_mcp_endpoint").map((a) => a.target);
  const aiUrls = plan.actions.filter((a) => a.kind === "probe_ai_route_auth").map((a) => a.target);
  if (mcpUrls.length > 0 || aiUrls.length > 0) {
    const aiPath = `${base}.ai.json`;
    await runPhase("ai", async () => {
      const ledger = createLedger(scope, { dir: evidenceDir });
      const recorder = createRecorder(guard, ledger);
      const res = await probeLiveAiAndMcp({ guard, recorder, mcpUrls, aiUrls });
      const count = (sev: "critical" | "high" | "medium" | "low") => res.findings.filter((f) => f.severity === sev).length;
      const aiReport: AiReport = {
        schema: 1,
        tool: `stranger-test ${VERSION}`,
        generatedAt: new Date().toISOString(),
        summary: {
          serversChecked: mcpUrls.length,
          sourcesChecked: aiUrls.length,
          findings: res.findings.length,
          critical: count("critical"),
          high: count("high"),
          medium: count("medium"),
          low: count("low"),
        },
        findings: res.findings,
        notTested: res.notTested,
      };
      writeJsonAtomic(aiPath, aiReport);
      say(`ai                ${mcpUrls.length} MCP / ${aiUrls.length} AI endpoint(s) probed, ${res.findings.length} finding(s)`);
      reportArgs.push("--ai", aiPath);
    });
  } else {
    skipped.push("ai (no AI/MCP endpoints discovered)");
  }

  // 8. Live third-party data egress analysis (from browser capture)
  if (crawl?.available && crawl.requests.length > 0) {
    const egressPath = `${base}.egress.json`;
    await runPhase("egress", async () => {
      const events = extractVendorEventsFromRequests(targetOrigin, crawl!.requests);
      const egressReport = runEgressAudit({ vendorEvents: events });
      writeJsonAtomic(egressPath, egressReport);
      say(summarizeEgress(egressReport));
      reportArgs.push("--egress", egressPath);
    });
  } else {
    skipped.push("egress (requires Playwright browser capture)");
  }

  // 9. Auto-chained Supabase anonymous access (explicit --supabase OR discovered in-scope ref)
  const discoveredRef = inventory?.backends?.supabase?.find((p) => p.scope === "in_scope")?.ref;
  const effectiveRef = supabaseRef ?? scope.targets.supabase_projects[0] ?? discoveredRef;
  if (effectiveRef) {
    const anonPath = `${base}.anon.json`;
    await runPhase("anon", async () => {
      const anonArgs = [targetUrl, "--out", anonPath, "--inventory-out", inventoryPath];
      if (guessTables) anonArgs.push("--guess-tables");
      if (catalogPath) anonArgs.push("--catalog", catalogPath);
      for (const s of sqlPaths) anonArgs.push("--sql", s);
      await anonCommand(scope, scopePath, guard, anonArgs, say);
      if (existsSync(anonPath)) reportArgs.push("--anon", anonPath);
    });
  } else {
    skipped.push("anon (no in-scope Supabase project discovered or passed via --supabase <ref>)");
  }

  // 10. After-login: Two-account isolation
  if (isolationPath) {
    const isoPath = `${base}.isolation.json`;
    await runPhase("isolate", async () => {
      const isoArgs = [isolationPath!, "--out", isoPath];
      if (existsSync(inventoryPath)) isoArgs.push("--inventory", inventoryPath);
      await isolateCommand(scope, scopePath, guard, isoArgs, say);
      if (existsSync(isoPath)) reportArgs.push("--isolation", isoPath);
    });
  } else {
    skipped.push("isolate (pass --isolation <file>)");
  }

  // 11. Storage exposure
  if (effectiveRef && buckets.length > 0) {
    const storagePath = `${base}.storage.json`;
    await runPhase("storage", async () => {
      const stArgs = ["--project-ref", effectiveRef, "--out", storagePath];
      for (const b of buckets) stArgs.push("--bucket", b);
      for (const s of sqlPaths) stArgs.push("--sql", s);
      await storageCommand(scopePath, stArgs, ownerTerms, say, { scope, guard });
      if (existsSync(storagePath)) reportArgs.push("--storage", storagePath);
    });
  } else {
    skipped.push("storage (pass --supabase <ref> --bucket <name>)");
  }

  // 12. Database internals
  if (catalogPath || sqlPaths.length > 0) {
    const internalsPath = `${base}.internals.json`;
    await runPhase("internals", async () => {
      const intArgs = ["--out", internalsPath];
      if (catalogPath) intArgs.push("--catalog", catalogPath);
      for (const s of sqlPaths) intArgs.push("--sql", s);
      await internalsCommand(scopePath, intArgs, ownerTerms, say);
      if (existsSync(internalsPath)) reportArgs.push("--internals", internalsPath);
    });
  } else {
    skipped.push("internals (pass --catalog <file> or --sql <path>)");
  }

  skipped.push("github/deps (excluded)");
  skipped.push("payments (excluded)");

  // 13. Unified report (includes chained key+DB Critical finding correlation)
  say(`\n=== report ===`);
  await reportCommand(scope, scopePath, reportArgs, say);

  say(`\naudit complete`);
  say(`  ran               ${ran.join(", ") || "none"}`);
  say(`  skipped           ${skipped.join("; ")}`);
  return ExitCode.OK;
}
