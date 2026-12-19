#!/usr/bin/env node
import { dirname, join } from "node:path";
import { ExitCode, StrangerTestError, UsageError } from "./errors.js";
import { createGuard } from "./guard.js";
import { assertWindowOpen, loadScope } from "./scope.js";
import { VERSION } from "./version.js";

const HELP = `stranger-test ${VERSION}

Usage:
  stranger-test validate <scope.json>
  stranger-test check <scope.json> <METHOD> <url>

validate  Load the scope, validate it, confirm the engagement window is open.
check     Ask the guard whether a request would be allowed. Offline: nothing is sent.

Create a file named STOP next to the scope file to engage the kill switch.
Exit codes: 0 ok, 2 usage, 10-14 scope problems, 20-26 guard denials, 30 transport.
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
  if (cmd !== "validate" && cmd !== "check") throw new UsageError(`unknown command: ${cmd}`);
  if (scopePath === undefined) throw new UsageError(`${cmd} needs a scope file`);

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
