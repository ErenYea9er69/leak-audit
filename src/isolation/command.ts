import { readFileSync, statSync } from "node:fs";
import { resolve } from "node:path";
import { ExitCode, StrangerTestError, UsageError } from "../errors.js";
import type { Guard } from "../guard.js";
import { createLedger } from "../ledger.js";
import { createRecorder } from "../recorder.js";
import { createRedactor } from "../redact.js";
import { ReconAbort } from "../recon/fetcher.js";
import type { Inventory } from "../recon/inventory.js";
import type { Scope } from "../scope.js";
import { loadIsolationConfig } from "./config.js";
import { summarizeIsolation, writeIsolationReportFile } from "./report.js";
import { runIsolation } from "./run.js";

const out = (line: string): void => void process.stdout.write(`${line}\n`);

function intFlag(name: string, v: string | undefined, min: number, max: number): number {
  if (v === undefined || !/^\d{1,6}$/.test(v) || Number(v) < min || Number(v) > max) {
    throw new UsageError(`${name} needs a whole number from ${min} to ${max}`);
  }
  return Number(v);
}

export const ISOLATE_USAGE = `  stranger-test isolate <scope.json> <isolation.json> [--inventory <file>] [--max-requests N] [--out <file>]`;

export const ISOLATE_DESCRIPTION = `isolate   Phase 5 two-account isolation test: verifies horizontal IDOR, vertical privilege escalation,
          tenant boundary isolation, and direct-API bypass using operator-provided role tokens (via env vars).
          GET only, logged to the evidence ledger, zero raw tokens/rows written to <scope>.isolation.json (or --out).`;

export async function isolateCommand(
  scope: Scope,
  scopePath: string,
  guard: Guard,
  args: string[],
  say: (line: string) => void = out,
): Promise<number> {
  const [configPath, ...flags] = args;
  if (configPath === undefined || configPath.startsWith("--")) {
    throw new UsageError("isolate needs <scope.json> <isolation.json>");
  }
  let maxRequests: number | undefined;
  let inventoryPath: string | undefined;
  let outPath = `${resolve(scopePath)}.isolation.json`;

  for (let i = 0; i < flags.length; i++) {
    const f = flags[i]!;
    if (f === "--max-requests") maxRequests = intFlag(f, flags[++i], 1, 2000);
    else if (f === "--inventory") {
      const v = flags[++i];
      if (v === undefined || v === "") throw new UsageError("--inventory needs a file name");
      inventoryPath = resolve(v);
    } else if (f === "--out") {
      const v = flags[++i];
      if (v === undefined || v === "") throw new UsageError("--out needs a file name");
      outPath = resolve(v);
    } else throw new UsageError(`unknown option for isolate: ${f}`);
  }

  const config = loadIsolationConfig(resolve(configPath));
  let inventory: Inventory | undefined;
  if (inventoryPath !== undefined) {
    try {
      const st = statSync(inventoryPath);
      if (st.size > 32 * 1024 * 1024) throw new UsageError(`inventory file ${inventoryPath} exceeds 32 MiB`);
      inventory = JSON.parse(readFileSync(inventoryPath, "utf8")) as Inventory;
    } catch (e) {
      if (e instanceof UsageError) throw e;
      throw new UsageError(`cannot read inventory file ${inventoryPath}: ${(e as Error).message}`);
    }
  }

  const ledger = createLedger(scope, { dir: `${resolve(scopePath)}.evidence` });
  const recorder = createRecorder(guard, ledger);
  const redactor = createRedactor({ extraTerms: [scope.authorization.owner_name, scope.emergency_contact.name] });

  let report;
  try {
    report = await runIsolation({
      guard,
      recorder,
      redactor,
      config,
      ledger,
      ...(inventory !== undefined ? { inventory } : {}),
      ...(maxRequests !== undefined ? { maxRequests } : {}),
    });
  } catch (e) {
    if (e instanceof ReconAbort) throw new StrangerTestError(e.code, e.message);
    throw e;
  }

  writeIsolationReportFile(outPath, report);
  say(summarizeIsolation(report));
  say(`report            ${outPath}`);
  say(`evidence          ${ledger.dir} (run verify to check the ledger)`);

  if (report.aborted !== undefined) return ExitCode[report.aborted.code as keyof typeof ExitCode] ?? ExitCode.INTERNAL;
  if (report.summary.tested === 0 && report.roles.some((r) => r.status === "rejected")) {
    throw new StrangerTestError("TRANSPORT", "all role credentials were rejected; nothing was tested");
  }
  return ExitCode.OK;
}
