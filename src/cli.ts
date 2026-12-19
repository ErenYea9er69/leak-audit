#!/usr/bin/env node
import { existsSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileBudget } from "./budget.js";
import { ExitCode, StrangerTestError, UsageError } from "./errors.js";
import { createGuard } from "./guard.js";
import { createLedger } from "./ledger.js";
import { LEDGER_FILE, readLedgerState, verifyLedger } from "./ledger-format.js";
import { assertWindowOpen, engagementId, loadScope, type Scope } from "./scope.js";
import { VERSION } from "./version.js";

const HELP = `stranger-test ${VERSION}

Usage:
  stranger-test validate <scope.json>
  stranger-test check <scope.json> <METHOD> <url>
  stranger-test verify <scope.json>
  stranger-test purge <scope.json> <report-file>

validate  Load the scope, validate it, confirm the engagement window is open.
check     Ask the guard whether a request would be allowed. Offline: nothing is sent.
verify    Check the evidence ledger kept next to the scope file: hash chain, capture files, purge records, and that every
          request the budget counted has a ledger line. Read-only. Works after the window has closed.
purge     After the report is delivered: delete the capture files, keep the ledger, record the deletion in it.
          <report-file> must exist; its sha256 is written to the ledger. Works after the window has closed.

Create a file named STOP next to the scope file to engage the kill switch.
Exit codes: 0 ok, 2 usage, 10-14 scope problems, 20-26 guard denials, 30 transport, 40-43 evidence problems.
`;

// `stranger-test validate | head` closes the pipe early; that is not an error worth a stack trace.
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

/** Where createLedger keeps the evidence for a scope loaded from this path. */
function evidenceDir(scopePath: string): string {
  return `${resolve(scopePath)}.evidence`;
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
    // Every request the budget counted must have a request or a failure line. A refused request has a failure line and
    // no budget, so the ledger may hold more than the budget; it may never hold less.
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

function run(argv: string[]): number {
  const [cmd, scopePath, ...rest] = argv;
  if (cmd === undefined || cmd === "--help" || cmd === "-h") {
    out(HELP);
    return cmd === undefined ? ExitCode.USAGE : ExitCode.OK;
  }
  if (cmd === "--version" || cmd === "-v") {
    out(VERSION);
    return ExitCode.OK;
  }
  if (cmd !== "validate" && cmd !== "check" && cmd !== "verify" && cmd !== "purge") throw new UsageError(`unknown command: ${cmd}`);
  if (scopePath === undefined) throw new UsageError(`${cmd} needs a scope file`);

  // Evidence work happens after delivery, usually after the window has closed, so it does not check the window.
  if (cmd === "verify") {
    if (rest.length > 0) throw new UsageError("verify takes only a scope file");
    return verifyEvidence(loadScope(scopePath), scopePath);
  }
  if (cmd === "purge") {
    const [reportPath, ...extra] = rest;
    if (reportPath === undefined || extra.length > 0) throw new UsageError("purge needs <scope.json> <report-file>");
    return purgeEvidence(loadScope(scopePath), scopePath, reportPath);
  }

  const scope = loadScope(scopePath);
  assertWindowOpen(scope, Date.now());
  // Building the guard also refuses to proceed when the STOP file is present, so validate cannot say OK over a stop.
  const guard = createGuard(scope, { killFile: join(dirname(scopePath), "STOP") });

  if (cmd === "validate") {
    if (rest.length > 0) throw new UsageError("validate takes only a scope file");
    const a = scope.authorization;
    const t = scope.targets;
    out("scope OK");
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
    out(`  emergency    ${c.name} <${c.email}> ${c.phone}`);
    return ExitCode.OK;
  }

  const [method, url, ...extra] = rest;
  if (method === undefined || url === undefined || extra.length > 0) throw new UsageError("check needs <METHOD> <url>");
  const approved = guard.evaluate({ method, url });
  out(`ALLOW ${approved.method} ${approved.url}`);
  return ExitCode.OK;
}

try {
  process.exitCode = run(process.argv.slice(2));
} catch (e) {
  if (e instanceof StrangerTestError) {
    process.stderr.write(`error[${e.code}]: ${e.message}\n`);
    process.exitCode = e.exitCode;
  } else {
    process.stderr.write(`internal error: ${(e as Error).stack ?? String(e)}\n`);
    process.exitCode = ExitCode.INTERNAL;
  }
}
