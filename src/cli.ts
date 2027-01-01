#!/usr/bin/env node
import { existsSync, renameSync, writeFileSync } from "node:fs";
import { createInterface } from "node:readline/promises";
import { dirname, join, resolve } from "node:path";
import { runAiAgentLoop } from "./agent/executor.js";
import { createLlmClient, resolveLlmConfig } from "./agent/llm.js";
import { aiCommand, AI_DESCRIPTION, AI_USAGE } from "./ai/command.js";
import { anonCommand, ANON_DESCRIPTION, ANON_USAGE } from "./anon/command.js";
import { auditCommand, AUDIT_DESCRIPTION, AUDIT_USAGE } from "./audit/command.js";
import { authCommand, AUTH_DESCRIPTION, AUTH_USAGE } from "./auth/command.js";
import { fileBudget } from "./budget.js";
import { depsCommand, DEPS_DESCRIPTION, DEPS_USAGE } from "./deps/command.js";
import { dnsCommand, DNS_DESCRIPTION, DNS_USAGE } from "./dns/command.js";
import { egressCommand, EGRESS_DESCRIPTION, EGRESS_USAGE } from "./egress/command.js";
import { ExitCode, StrangerTestError, UsageError } from "./errors.js";
import { fixCommand, retestCommand, sarifCommand, FIX_DESCRIPTION, FIX_USAGE } from "./fix/command.js";
import { createGuard } from "./guard.js";
import { internalsCommand, INTERNALS_DESCRIPTION, INTERNALS_USAGE } from "./internals/command.js";
import { isolateCommand, ISOLATE_DESCRIPTION, ISOLATE_USAGE } from "./isolation/command.js";
import { createLedger } from "./ledger.js";
import { LEDGER_FILE, readLedgerState, verifyLedger } from "./ledger-format.js";
import { massAssignmentCommand, MASS_ASSIGNMENT_DESCRIPTION, MASS_ASSIGNMENT_USAGE } from "./mass-assignment/command.js";
import { createBigModeMcpEngine, runMcpStdioServer } from "./mcp/server.js";
import { ReconAbort } from "./recon/fetcher.js";
import { summarize, writeInventoryFile } from "./recon/inventory.js";
import { runRecon } from "./recon/recon.js";
import { createRecorder } from "./recorder.js";
import { createRedactor } from "./redact.js";
import { reportCommand, REPORT_DESCRIPTION, REPORT_USAGE } from "./report/command.js";
import { assertWindowOpen, engagementId, loadScope, parseScope, type Scope } from "./scope.js";
import { secretsCommand, SECRETS_DESCRIPTION, SECRETS_USAGE } from "./secrets/command.js";
import { resolveTargetUrlFromScope, verifyScopeAuthorization } from "./security/auth-context.js";
import { storageCommand, STORAGE_DESCRIPTION, STORAGE_USAGE } from "./storage/command.js";
import { VERSION } from "./version.js";
import { webCommand, WEB_DESCRIPTION, WEB_USAGE } from "./web/command.js";

const HELP = `stranger-test ${VERSION} (Big Mode only)

Usage:
  stranger-test init <https-url> [--supabase <ref>] [--owner <name>] [--email <email>] [--permission <ref>]
                                 [--environment staging|production|preview] [--phone +E164] [--days N]
                                 [--canary-table canary_name]... [--out <scope.json>]
  stranger-test validate <scope.json>
  stranger-test check <scope.json> <METHOD> <url>
  stranger-test verify <scope.json>
  stranger-test purge <scope.json> <report-file>
${AUDIT_USAGE}
  stranger-test mcp [--require-auth] [--auth-token-env NAME] [--scope <scope.json>]
  stranger-test agent <scope.json> --goal "<task>" [--max-steps N] [--model <name>] [--base-url <url>]
                                                    [--api-key-env NAME] [--out <file>]
  stranger-test recon <scope.json> <https-url> [--max-requests N] [--max-scripts N] [--max-maps N]
                                               [--no-exposure] [--no-source-maps] [--out <file>]
  stranger-test web <scope.json> <https-url> [--path </path> ...] [--max-requests N] [--out <file>]
${DEPS_USAGE}
${DNS_USAGE}
${AI_USAGE}
${EGRESS_USAGE}
${ANON_USAGE}
${ISOLATE_USAGE}
${INTERNALS_USAGE}
${STORAGE_USAGE}
${SECRETS_USAGE}
${AUTH_USAGE}
${REPORT_USAGE}
${FIX_USAGE}
${MASS_ASSIGNMENT_USAGE}

init      Guide the operator through a real scope setup. Never invents owner, permission reference, or contact number.
validate  Load the scope, validate it, confirm the engagement window is open and STOP kill switch is clear.
check     Ask the guard whether a request would be allowed. Offline: nothing is sent.
verify    Check the evidence ledger kept next to the scope file: hash chain, capture files, purge records, and budget.
purge     After the report is delivered: delete capture files, keep the ledger, record the report sha256.
mcp       Start the Big Mode JSON-RPC 2.0 MCP server over stdio exposing all audit tools with strict auth & schemas.
agent     Run the AI-driven Big Mode multi-step execution loop over the MCP tool catalog using a configured LLM.
${AUDIT_DESCRIPTION}
recon     Read the target like a stranger's browser and write a redacted inventory (GET/HEAD only, through guard + ledger).
${WEB_DESCRIPTION}
${DEPS_DESCRIPTION}
${DNS_DESCRIPTION}
${AI_DESCRIPTION}
${EGRESS_DESCRIPTION}
${ANON_DESCRIPTION}
${ISOLATE_DESCRIPTION}
${INTERNALS_DESCRIPTION}
${STORAGE_DESCRIPTION}
${SECRETS_DESCRIPTION}
${AUTH_DESCRIPTION}
${REPORT_DESCRIPTION}
${FIX_DESCRIPTION}
${MASS_ASSIGNMENT_DESCRIPTION}

Every live check requires a real owner-approved scope.json. Create a file named STOP next to the scope file to engage the kill switch.
Exit codes: 0 ok, 2 usage, 10-14 scope problems, 20-26 guard denials, 30 transport, 40-43 evidence problems, 50 regression.
`;

process.stdout.on("error", (e: NodeJS.ErrnoException) => {
  if (e.code === "EPIPE") process.exit(process.exitCode ?? 0);
  throw e;
});

function out(line: string): void {
  process.stdout.write(`${line}\n`);
}

function list(items: readonly string[]): string {
  return items.length > 0 ? items.join(", ") : "-";
}

function evidenceDir(scopePath: string): string {
  return `${resolve(scopePath)}.evidence`;
}

function intFlag(name: string, v: string | undefined, min: number, max: number): number {
  if (v === undefined || !/^\d{1,6}$/.test(v) || Number(v) < min || Number(v) > max) {
    throw new UsageError(`${name} needs a whole number from ${min} to ${max}`);
  }
  return Number(v);
}

function writeJsonAtomic(path: string, data: unknown): void {
  const target = resolve(path);
  const tmp = `${target}.${process.pid}.tmp`;
  writeFileSync(tmp, `${JSON.stringify(data, null, 2)}\n`, { mode: 0o600 });
  renameSync(tmp, target);
}

function verifyEvidence(scope: Scope, scopePath: string): number {
  const dir = evidenceDir(scopePath);
  const ledgerPath = join(dir, LEDGER_FILE);
  if (!existsSync(ledgerPath)) throw new UsageError(`no ledger at ${ledgerPath}`);
  const report = verifyLedger(dir);
  let requests = 0;
  let failures = 0;
  if (report.ok) {
    const state = readLedgerState(ledgerPath);
    const init = state.entries.find((e) => e.line.type === "init")?.line;
    if (init?.type === "init" && init.engagement !== engagementId(scope)) {
      report.problems.push("the ledger belongs to a different engagement than this scope file");
    }
    for (const { line } of state.entries) {
      if (line.type === "request") requests++;
      else if (line.type === "failure") failures++;
    }
    try {
      const counted = fileBudget({
        max: scope.limits.max_requests,
        intervalMs: 1,
        path: `${resolve(scopePath)}.usage.json`,
        engagement: engagementId(scope),
      }).used();
      if (requests + failures < counted) {
        report.problems.push(`the budget counted ${counted} requests but the ledger accounts for only ${requests + failures}: some traffic was not recorded`);
      }
    } catch {
      report.warnings.push("the usage file could not be read, so the ledger could not be compared with the request count");
    }
    report.ok = report.problems.length === 0;
  }
  out(report.ok ? "ledger OK" : "ledger NOT OK");
  out(`  entries   ${report.entries} (${requests} responses, ${failures} failures)`);
  out(`  head      seq ${report.head.seq} sha256 ${report.head.sha256}`);
  if (report.tornTail) out("  warning   the last write was cut short; the next record marks it as recovered");
  for (const w of report.warnings) out(`  warning   ${w}`);
  for (const p of report.problems) out(`  problem   ${p}`);
  return report.ok ? ExitCode.OK : ExitCode.LEDGER_CORRUPT;
}

function purgeEvidence(scope: Scope, scopePath: string, reportPath: string): number {
  if (!existsSync(join(evidenceDir(scopePath), LEDGER_FILE))) throw new UsageError("no ledger found next to this scope file; nothing to purge");
  const r = createLedger(scope).purge({ reportPath });
  out(`purged ${r.deleted.length} capture file(s), ${r.bytes} bytes; the ledger was kept`);
  out(`  report     sha256 ${r.reportSha256}`);
  out(`  purge id   ${r.purgeId}`);
  if (r.orphans.length > 0) out(`  orphans    ${r.orphans.length} (capture files the ledger had no line for; deleted too)`);
  if (r.modified.length > 0) out(`  modified   ${r.modified.length} (capture files that no longer matched their ledger hash; deleted too)`);
  if (r.skipped > 0) out(`  skipped    ${r.skipped} (not plain capture files; left alone)`);
  if (r.remaining > 0) out(`  remaining  ${r.remaining} capture files; run purge again`);
  return ExitCode.OK;
}

const KNOWN_COMMANDS = new Set([
  "init", "validate", "check", "verify", "purge", "audit", "mcp", "agent",
  "recon", "web", "deps", "dns", "ai", "egress", "anon", "isolate",
  "internals", "storage", "secrets", "auth", "report", "fix", "retest", "sarif",
  "mass-assignment",
]);

async function run(argv: string[]): Promise<number> {
  const [cmd, scopePath, ...rest] = argv;
  if (cmd === undefined || cmd === "--help" || cmd === "-h") {
    out(HELP);
    return cmd === undefined ? ExitCode.USAGE : ExitCode.OK;
  }
  if (cmd === "--version" || cmd === "-v") {
    out(VERSION);
    return ExitCode.OK;
  }
  if (!KNOWN_COMMANDS.has(cmd)) throw new UsageError(`unknown command: ${cmd}`);

  if (cmd === "mcp") {
    const mcpArgs = scopePath !== undefined ? [scopePath, ...rest] : [];
    let requireAuth = false;
    let authTokenEnv: string | undefined;
    let defaultScopePath: string | undefined;
    for (let i = 0; i < mcpArgs.length; i++) {
      const f = mcpArgs[i]!;
      if (f === "--require-auth") requireAuth = true;
      else if (f === "--auth-token-env") {
        const v = mcpArgs[++i];
        if (!v || !/^[A-Z_][A-Z0-9_]{0,127}$/.test(v)) throw new UsageError("--auth-token-env needs an uppercase env var name");
        authTokenEnv = v;
      } else if (f === "--scope") {
        const v = mcpArgs[++i];
        if (!v || v.trim() === "") throw new UsageError("--scope needs a scope.json path");
        defaultScopePath = resolve(v);
      } else throw new UsageError(`unknown option for mcp: ${f}`);
    }
    await runMcpStdioServer({
      requireAuth,
      ...(authTokenEnv !== undefined ? { authTokenEnv } : {}),
      ...(defaultScopePath !== undefined ? { defaultScopePath } : {}),
    });
    return ExitCode.OK;
  }

  if (scopePath === undefined) {
    if (cmd === "init") throw new UsageError("init needs <https-url>");
    if (cmd === "retest") throw new UsageError("retest needs <before.json> <after.json>");
    if (cmd === "sarif") throw new UsageError("sarif needs <audit.json>");
    throw new UsageError(`${cmd} needs a real owner-approved scope.json`);
  }

  if (cmd === "init") {
    let targetHost: string;
    let urlSupabaseRef: string | undefined;
    try {
      const u = new URL(scopePath);
      if (u.protocol !== "https:" || u.username || u.password || u.port || u.search || u.hash || u.pathname !== "/") {
        throw new Error("must be an https origin without credentials, port, path, query or fragment");
      }
      targetHost = u.hostname.toLowerCase();
      const project = /^([a-z]{20})\.supabase\.co$/.exec(targetHost);
      if (project !== null) urlSupabaseRef = project[1];
    } catch {
      throw new UsageError(`init needs a valid https URL, got: ${scopePath}`);
    }
    let supabaseRef: string | undefined;
    let ownerName: string | undefined;
    let ownerEmail: string | undefined;
    let permissionRef: string | undefined;
    let environment: "production" | "staging" | "preview" | undefined;
    let phone: string | undefined;
    let days = 7;
    let outFile = resolve("scope.json");
    const canaryTables: string[] = [];
    for (let i = 0; i < rest.length; i++) {
      const f = rest[i]!;
      if (f === "--supabase") supabaseRef = rest[++i];
      else if (f === "--owner") ownerName = rest[++i];
      else if (f === "--email") ownerEmail = rest[++i];
      else if (f === "--permission") permissionRef = rest[++i];
      else if (f === "--environment") {
        const v = rest[++i];
        if (v !== "production" && v !== "staging" && v !== "preview") throw new UsageError("--environment must be production, staging or preview");
        environment = v;
      } else if (f === "--phone") phone = rest[++i];
      else if (f === "--days") days = intFlag(f, rest[++i], 1, 30);
      else if (f === "--canary-table") {
        const v = rest[++i];
        if (v === undefined || !/^canary_[a-z0-9_]{1,56}$/.test(v)) throw new UsageError("--canary-table must be named canary_<something>");
        canaryTables.push(v);
      } else if (f === "--out") {
        const v = rest[++i];
        if (v === undefined || v.trim() === "") throw new UsageError("--out needs a file path");
        outFile = resolve(v);
      } else throw new UsageError(`unknown option for init: ${f}`);
    }
    if (supabaseRef !== undefined && !/^[a-z]{20}$/.test(supabaseRef)) throw new UsageError("--supabase must be a 20-letter lowercase project ref");
    if (urlSupabaseRef !== undefined && supabaseRef !== undefined && urlSupabaseRef !== supabaseRef) throw new UsageError("--supabase does not match the Supabase project URL");
    supabaseRef ??= urlSupabaseRef;

    if (ownerName === undefined || ownerEmail === undefined || permissionRef === undefined || environment === undefined || (canaryTables.length > 0 && phone === undefined)) {
      if (!process.stdin.isTTY || !process.stdout.isTTY) {
        throw new UsageError("init needs --owner, --email, --permission and --environment. Add --phone when using --canary-table.");
      }
      const rl = createInterface({ input: process.stdin, output: process.stdout });
      try {
        const ask = async (label: string, current: string | undefined): Promise<string> => {
          if (current !== undefined && current.trim() !== "") return current.trim();
          const value = (await rl.question(`${label}: `)).trim();
          if (value === "") throw new UsageError(`${label} is required; no scope file was written`);
          return value;
        };
        ownerName = await ask("Owner name", ownerName);
        ownerEmail = await ask("Owner email", ownerEmail);
        permissionRef = await ask("Authorization reference (ticket, contract or written approval)", permissionRef);
        if (environment === undefined) {
          const e = (await rl.question("Environment (production/staging/preview): ")).trim();
          if (e !== "production" && e !== "staging" && e !== "preview") throw new UsageError("environment must be production, staging or preview; no scope file was written");
          environment = e;
        }
        if (canaryTables.length > 0) phone = await ask("Emergency phone in E.164 format", phone);
      } finally {
        rl.close();
      }
    }
    if (ownerName === undefined || ownerEmail === undefined || permissionRef === undefined || environment === undefined) {
      throw new UsageError("init is missing required owner or authorization details");
    }
    if (canaryTables.length > 0 && phone === undefined) {
      throw new UsageError("--canary-table requires --phone with a real E.164 emergency number");
    }

    const nowMs = Date.now();
    const windowStart = new Date(nowMs - 60_000);
    const draft = {
      version: 1,
      authorization: {
        owner_name: ownerName,
        owner_email: ownerEmail,
        permission_ref: permissionRef,
        granted_on: windowStart.toISOString().slice(0, 10),
      },
      window: {
        start: windowStart.toISOString(),
        end: new Date(nowMs + days * 86_400_000).toISOString(),
      },
      environment,
      targets: {
        hosts: urlSupabaseRef === undefined ? [targetHost] : [],
        api_bases: [],
        supabase_projects: supabaseRef !== undefined ? [supabaseRef] : [],
      },
      allowed_actions: canaryTables.length > 0 ? ["read", "canary_write"] : ["read"],
      canary_tables: canaryTables,
      limits: { max_requests: 200, max_requests_per_second: 2 },
      emergency_contact: { name: ownerName, email: ownerEmail, ...(phone !== undefined ? { phone } : {}) },
    };
    parseScope(draft);
    writeFileSync(outFile, `${JSON.stringify(draft, null, 2)}\n`, { flag: "wx", mode: 0o600 });
    loadScope(outFile);
    out(`created ${outFile}`);
    out("authorization and owner details came from the operator; review the generated targets and request limits before running.");
    out("next (Big Mode):");
    out(`  stranger-test validate ${outFile}`);
    out(`  stranger-test audit ${outFile}`);
    out(`  stranger-test agent ${outFile} --goal "Run a full Big Mode security audit and summarize findings"`);
    out(`  stranger-test mcp --scope ${outFile}`);
    return ExitCode.OK;
  }

  // Post-engagement tools work after the window closes.
  if (cmd === "verify") {
    if (rest.length > 0) throw new UsageError("verify takes only a scope file");
    return verifyEvidence(loadScope(scopePath), scopePath);
  }
  if (cmd === "purge") {
    const [reportPath, ...extra] = rest;
    if (reportPath === undefined || extra.length > 0) throw new UsageError("purge needs <scope.json> <report-file>");
    return purgeEvidence(loadScope(scopePath), scopePath, reportPath);
  }
  if (cmd === "retest") return retestCommand([scopePath, ...rest]);
  if (cmd === "sarif") return sarifCommand([scopePath, ...rest]);
  if (cmd === "fix") return fixCommand(scopePath, rest);
  if (cmd === "report") return reportCommand(loadScope(scopePath), scopePath, rest);

  // Offline analyzers (still require a real scope file).
  if (cmd === "internals") {
    const scope = loadScope(scopePath);
    return internalsCommand(scopePath, rest, [scope.authorization.owner_name, scope.emergency_contact.name]);
  }
  if (cmd === "secrets") {
    const scope = loadScope(scopePath);
    return secretsCommand(scopePath, rest, [scope.authorization.owner_name, scope.emergency_contact.name]);
  }
  if (cmd === "deps") {
    loadScope(scopePath);
    return depsCommand(scopePath, rest, out);
  }
  if (cmd === "ai") {
    loadScope(scopePath);
    return aiCommand(scopePath, rest, out);
  }
  if (cmd === "egress") {
    loadScope(scopePath);
    return egressCommand(scopePath, rest, out);
  }

  if (cmd === "dns") {
    const liveIdx = rest.indexOf("--live");
    if (liveIdx >= 0) {
      const domain = rest[liveIdx + 1];
      if (!domain) throw new UsageError("--live needs a domain name");
      verifyScopeAuthorization(scopePath, {
        requireOpenWindow: true,
        requireNotKilled: true,
        targetUrl: `https://${domain}`,
      });
    } else {
      loadScope(scopePath);
    }
    return dnsCommand(scopePath, rest, out);
  }

  if (cmd === "storage") {
    const scope = loadScope(scopePath);
    const wantsLive = rest.includes("--project-ref") || rest.includes("--bucket") || rest.includes("--private-path");
    if (wantsLive) {
      assertWindowOpen(scope, Date.now());
      const guard = createGuard(scope, { killFile: join(dirname(scopePath), "STOP") });
      return storageCommand(scopePath, rest, [scope.authorization.owner_name, scope.emergency_contact.name], out, { scope, guard });
    }
    return storageCommand(scopePath, rest, [scope.authorization.owner_name, scope.emergency_contact.name]);
  }

  if (cmd === "auth") {
    const scope = loadScope(scopePath);
    const wantsLive = rest.includes("--inspect-url") || rest.includes("--rate-limit-url");
    if (wantsLive) {
      assertWindowOpen(scope, Date.now());
      const guard = createGuard(scope, { killFile: join(dirname(scopePath), "STOP") });
      return authCommand(scopePath, rest, [scope.authorization.owner_name, scope.emergency_contact.name], out, { scope, guard });
    }
    return authCommand(scopePath, rest, [scope.authorization.owner_name, scope.emergency_contact.name]);
  }

  if (cmd === "agent") {
    let goal: string | undefined;
    let maxSteps = 8;
    let model: string | undefined;
    let baseUrl: string | undefined;
    let apiKeyEnv: string | undefined;
    let outPath: string | undefined;
    for (let i = 0; i < rest.length; i++) {
      const f = rest[i]!;
      if (f === "--goal") goal = rest[++i];
      else if (f === "--max-steps") maxSteps = intFlag(f, rest[++i], 1, 25);
      else if (f === "--model") model = rest[++i];
      else if (f === "--base-url") baseUrl = rest[++i];
      else if (f === "--api-key-env") apiKeyEnv = rest[++i];
      else if (f === "--out") outPath = rest[++i];
      else throw new UsageError(`unknown option for agent: ${f}`);
    }
    if (!goal || goal.trim().length < 3) throw new UsageError('agent needs --goal "<task>"');

    const llmConfig = resolveLlmConfig({
      ...(model !== undefined ? { model } : {}),
      ...(baseUrl !== undefined ? { baseUrl } : {}),
      ...(apiKeyEnv !== undefined ? { apiKeyEnv } : {}),
    });
    const llm = createLlmClient(llmConfig);
    const engine = createBigModeMcpEngine({ defaultScopePath: resolve(scopePath) }, (_method, params) => {
      const data = params["data"] as { message?: string } | undefined;
      if (data?.message) out(`  [progress] ${data.message}`);
    });
    const result = await runAiAgentLoop({
      goal,
      scopePath: resolve(scopePath),
      llm,
      maxSteps,
      invoker: {
        listToolDescriptors: () => engine.listTools(),
        callTool: (name, args) => engine.callTool(name, args),
      },
      onEvent: (event) => {
        out(`[step ${event.step}] ${event.type}: ${event.message}`);
      },
    });
    if (outPath) {
      writeJsonAtomic(outPath, result);
      out(`trace             ${resolve(outPath)}`);
    }
    out(`\nfinal summary:\n${result.finalSummary}`);
    return result.status === "failed" ? ExitCode.INTERNAL : ExitCode.OK;
  }

  // All remaining commands strictly require an open engagement window and clear kill switch.
  const verified = verifyScopeAuthorization(scopePath, { requireOpenWindow: true, requireNotKilled: true });
  const { scope, guard } = verified;

  if (cmd === "validate") {
    if (rest.length > 0) throw new UsageError("validate takes only a scope file");
    const a = scope.authorization;
    const t = scope.targets;
    out("scope OK (Big Mode)");
    out(`  owner        ${a.owner_name} <${a.owner_email}>`);
    out(`  permission   ${a.permission_ref} (granted ${a.granted_on})`);
    out(`  window       ${scope.window.start} to ${scope.window.end} (open)`);
    out(`  environment  ${scope.environment}`);
    out(`  hosts        ${list(t.hosts)}`);
    out(`  api_bases    ${list(t.api_bases)}`);
    out(`  supabase     ${list(t.supabase_projects.map((r) => `${r}.supabase.co`))}`);
    out(`  actions      ${list(scope.allowed_actions)}`);
    out(`  canary       ${list(scope.canary_tables)}`);
    out(`  budget       ${scope.limits.max_requests} requests, ${scope.limits.max_requests_per_second}/s`);
    const c = scope.emergency_contact;
    out(`  emergency    ${c.name} <${c.email}> ${c.phone ?? "(phone not supplied)"}`);
    return ExitCode.OK;
  }

  if (cmd === "audit") {
    const targetIdx = rest.indexOf("--target");
    const supIdx = rest.indexOf("--supabase");
    const explicitTarget = targetIdx >= 0 ? rest[targetIdx + 1] : undefined;
    const explicitSupabase = supIdx >= 0 ? rest[supIdx + 1] : undefined;
    if (targetIdx >= 0 && (!explicitTarget || explicitTarget.startsWith("--"))) {
      throw new UsageError("--target needs an https URL");
    }
    if (supIdx >= 0 && (!explicitSupabase || explicitSupabase.startsWith("--"))) {
      throw new UsageError("--supabase needs a 20-letter project ref");
    }
    const targetUrl = resolveTargetUrlFromScope(scope, explicitTarget, explicitSupabase);
    return auditCommand({
      scope,
      scopePath,
      guard,
      targetUrl,
      ...(explicitSupabase !== undefined ? { supabaseRef: explicitSupabase } : {}),
      args: rest,
      say: out,
    });
  }

  if (cmd === "recon") return reconCommand(scope, scopePath, guard, rest);
  if (cmd === "web") return webCommand(scope, scopePath, guard, createRecorder(guard, createLedger(scope)), rest, out);
  if (cmd === "anon") return anonCommand(scope, scopePath, guard, rest);
  if (cmd === "isolate") return isolateCommand(scope, scopePath, guard, rest);
  if (cmd === "mass-assignment") return massAssignmentCommand(scope, scopePath, guard, rest);

  const [method, url, ...extra] = rest;
  if (method === undefined || url === undefined || extra.length > 0) throw new UsageError("check needs <METHOD> <url>");
  const approved = guard.evaluate({ method, url });
  out(`ALLOW ${approved.method} ${approved.url}`);
  return ExitCode.OK;
}

async function reconCommand(scope: Scope, scopePath: string, guard: ReturnType<typeof createGuard>, args: string[]): Promise<number> {
  const [url, ...flags] = args;
  if (url === undefined || url.startsWith("--")) throw new UsageError("recon needs <scope.json> <https-url>");
  try {
    new URL(url);
  } catch {
    throw new UsageError(`recon needs a valid https URL, got: ${JSON.stringify(url.slice(0, 100))}`);
  }
  const o: { maxRequests?: number; maxScripts?: number; maxSourceMaps?: number; skipExposure?: boolean; skipSourceMaps?: boolean } = {};
  let outPath = `${resolve(scopePath)}.inventory.json`;
  for (let i = 0; i < flags.length; i++) {
    const f = flags[i]!;
    if (f === "--no-exposure") o.skipExposure = true;
    else if (f === "--no-source-maps") o.skipSourceMaps = true;
    else if (f === "--max-requests") o.maxRequests = intFlag(f, flags[++i], 1, 2000);
    else if (f === "--max-scripts") o.maxScripts = intFlag(f, flags[++i], 1, 500);
    else if (f === "--max-maps") o.maxSourceMaps = intFlag(f, flags[++i], 0, 100);
    else if (f === "--out") {
      const v = flags[++i];
      if (v === undefined || v === "") throw new UsageError("--out needs a file name");
      outPath = resolve(v);
    } else throw new UsageError(`unknown option for recon: ${f}`);
  }
  const ledger = createLedger(scope, { dir: evidenceDir(scopePath) });
  const recorder = createRecorder(guard, ledger);
  const redactor = createRedactor({ extraTerms: [scope.authorization.owner_name, scope.emergency_contact.name] });
  let code: number = ExitCode.OK;
  let result;
  try {
    result = await runRecon({ guard, recorder, redactor, target: url, ...o });
  } catch (e) {
    if (e instanceof ReconAbort) throw new StrangerTestError(e.code, e.message);
    throw e;
  }
  writeInventoryFile(outPath, result.inventory);
  out(summarize(result.inventory));
  out(`inventory  ${outPath}`);
  out(`evidence   ${evidenceDir(scopePath)} (run verify to check the ledger)`);
  if (!result.inventory.complete) code = ExitCode[result.inventory.aborted?.code as keyof typeof ExitCode] ?? ExitCode.INTERNAL;
  return code;
}

async function main(): Promise<void> {
  try {
    process.exitCode = await run(process.argv.slice(2));
  } catch (e) {
    if (e instanceof StrangerTestError) {
      process.stderr.write(`error[${e.code}]: ${e.message}\n`);
      process.exitCode = e.exitCode;
    } else {
      process.stderr.write(`internal error: ${(e as Error).stack ?? String(e)}\n`);
      process.exitCode = ExitCode.INTERNAL;
    }
  }
}

void main();
