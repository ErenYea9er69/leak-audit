import { resolve } from "node:path";
import { ExitCode, StrangerTestError, UsageError } from "../errors.js";
import type { Guard } from "../guard.js";
import { createLedger } from "../ledger.js";
import { createRecorder } from "../recorder.js";
import { createRedactor } from "../redact.js";
import { ReconAbort } from "../recon/fetcher.js";
import { summarize, writeInventoryFile } from "../recon/inventory.js";
import { runRecon } from "../recon/recon.js";
import type { Scope } from "../scope.js";
import { summarizeAnon, writeAnonReportFile } from "./report.js";
import { runAnon } from "./run.js";

// `stranger-test anon`: recon, then the anonymous-access test, in one process. They share one process because the
// publishable key travels from the first to the second in memory only; the inventory on disk holds a fingerprint, not the key.

const out = (line: string): void => void process.stdout.write(`${line}\n`);

function intFlag(name: string, v: string | undefined, min: number, max: number): number {
  if (v === undefined || !/^\d{1,6}$/.test(v) || Number(v) < min || Number(v) > max) throw new UsageError(`${name} needs a whole number from ${min} to ${max}`);
  return Number(v);
}

export const ANON_USAGE = `  stranger-test anon <scope.json> <https-url> [--max-requests N] [--recon-requests N] [--sample-rows 1-3]
                                              [--table <name>]... [--guess-tables] [--endpoints]
                                              [--no-exposure] [--no-source-maps]
                                              [--out <file>] [--inventory-out <file>]`;

export const ANON_DESCRIPTION = `anon      Run recon, then ask each backend table and function the app's code names for its data the way a stranger would:
          the publishable key and no session. GET only, limit 3, read-only on the server. Reports per resource whether
          data came back, what kinds of data (never the data itself), roughly how many rows, and a curl line that
          reproduces it. Written to <scope>.anon.json (or --out). A key the server rejects stops the run: refusals made
          with a bad key prove nothing.
          --table adds a table name the code does not spell out (repeatable). --guess-tables also tries about 50
          common table names (users, profiles, orders, ...) and any table the server suggests in an error; a guessed name that
          does not exist is counted, not listed. --endpoints also sends GET to the Edge
          Functions and /api paths the code names; off by default because a GET to an app route can have side effects.
          --recon-requests caps recon (default as for recon); --max-requests caps this section (default 60% of what is left,
          400 at most).`;

export async function anonCommand(scope: Scope, scopePath: string, guard: Guard, args: string[], say: (line: string) => void = out): Promise<number> {
  const [url, ...flags] = args;
  if (url === undefined || url.startsWith("--")) throw new UsageError("anon needs <scope.json> <https-url>");
  try {
    new URL(url);
  } catch {
    throw new UsageError(`anon needs a valid https URL, got: ${JSON.stringify(url.slice(0, 100))}`);
  }
  const recon: { maxRequests?: number; skipExposure?: boolean; skipSourceMaps?: boolean } = {};
  const anon: { maxRequests?: number; sampleRows?: number; endpoints?: boolean; guessTables?: boolean; extraTables: string[] } = { extraTables: [] };
  let outPath = `${resolve(scopePath)}.anon.json`;
  let inventoryPath = `${resolve(scopePath)}.inventory.json`;
  for (let i = 0; i < flags.length; i++) {
    const f = flags[i]!;
    if (f === "--endpoints") anon.endpoints = true;
    else if (f === "--guess-tables") anon.guessTables = true;
    else if (f === "--no-exposure") recon.skipExposure = true;
    else if (f === "--no-source-maps") recon.skipSourceMaps = true;
    else if (f === "--max-requests") anon.maxRequests = intFlag(f, flags[++i], 1, 2000);
    else if (f === "--recon-requests") recon.maxRequests = intFlag(f, flags[++i], 1, 2000);
    else if (f === "--sample-rows") anon.sampleRows = intFlag(f, flags[++i], 1, 3);
    else if (f === "--table") {
      const v = flags[++i];
      if (v === undefined || !/^[A-Za-z_][A-Za-z0-9_]{0,62}$/.test(v)) throw new UsageError("--table needs a plain table name (letters, digits, underscore)");
      if (anon.extraTables.length >= 200) throw new UsageError("at most 200 --table names");
      anon.extraTables.push(v);
    } else if (f === "--out" || f === "--inventory-out") {
      const v = flags[++i];
      if (v === undefined || v === "") throw new UsageError(`${f} needs a file name`);
      if (f === "--out") outPath = resolve(v);
      else inventoryPath = resolve(v);
    } else throw new UsageError(`unknown option for anon: ${f}`);
  }

  const ledger = createLedger(scope);
  const recorder = createRecorder(guard, ledger);
  const redactor = createRedactor({ extraTerms: [scope.authorization.owner_name, scope.emergency_contact.name] });

  let recced;
  try {
    recced = await runRecon({ guard, recorder, redactor, target: url, ...recon });
  } catch (e) {
    if (e instanceof ReconAbort) throw new StrangerTestError(e.code, e.message);
    throw e;
  }
  writeInventoryFile(inventoryPath, recced.inventory);
  say(summarize(recced.inventory));
  say(`inventory  ${inventoryPath}`);
  if (!recced.inventory.complete) {
    // Evidence and limits are not bargained with: a recon that stopped early is not a basis for a clean-looking Stranger Test.
    say("recon stopped early, so the anonymous-access test was not run");
    return ExitCode[recced.inventory.aborted?.code as keyof typeof ExitCode] ?? ExitCode.INTERNAL;
  }

  let report;
  try {
    report = await runAnon({ guard, recorder, redactor, inventory: recced.inventory, handoff: recced.handoff, ledger, ...anon });
  } catch (e) {
    if (e instanceof ReconAbort) throw new StrangerTestError(e.code, e.message);
    throw e;
  }
  writeAnonReportFile(outPath, report);
  say("");
  say(summarizeAnon(report));
  say(`report     ${outPath}`);
  say(`evidence   ${ledger.dir} (run verify to check the ledger)`);

  if (report.aborted !== undefined) return ExitCode[report.aborted.code as keyof typeof ExitCode] ?? ExitCode.INTERNAL;
  // Nothing was tested because the key was refused: exiting 0 would read as "a stranger can read nothing".
  const refused = report.projects.some((p) => p.keyControl?.status === "rejected") && report.summary.tested === 0;
  if (refused) throw new StrangerTestError("TRANSPORT", "the server rejected the publishable key, so nothing was read; the report says which project");
  return ExitCode.OK;
}
