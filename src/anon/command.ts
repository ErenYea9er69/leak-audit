import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, resolve } from "node:path";
import { ExitCode, StrangerTestError, UsageError } from "../errors.js";
import type { Guard } from "../guard.js";
import { createLedger } from "../ledger.js";
import { createRecorder } from "../recorder.js";
import { createRedactor } from "../redact.js";
import { ReconAbort } from "../recon/fetcher.js";
import { summarize, writeInventoryFile } from "../recon/inventory.js";
import { runRecon } from "../recon/recon.js";
import type { Scope } from "../scope.js";
import { analyzeSqlFiles } from "../internals/sql.js";
import { analyzeLiveCatalog, type LiveCatalogSnapshot } from "../internals/catalog.js";
import type { SqlFileInput } from "../internals/types.js";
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
                                              [--sql <file-or-dir>]... [--catalog <json>]
                                              [--no-exposure] [--no-source-maps]
                                              [--out <file>] [--inventory-out <file>]`;

export const ANON_DESCRIPTION = `anon      Run recon, then ask each backend table and function the app's code names for its data the way a stranger would:
          the publishable key and no session. PostgREST table reads are GET, limit 3; detected Supabase pg_graphql uses a
          tightly bounded POST selecting __typename only. RPC POST runs only when the owner scope allowlists the name and
          SQL/catalog evidence proves STABLE or IMMUTABLE plus a set-returning function. Server Actions remain untested.
          Reports per-resource evidence, never row values, and a curl reproduction. A rejected key stops the run.
          --table adds a known table; --guess-tables tries a bounded list of common names. --endpoints opts into app/Edge
          route GETs. --sql and --catalog supply function volatility evidence for safe RPC POST probes. Known-table coverage
          counts names discovered in code/--table, not the full deployed schema. --recon-requests and --max-requests cap work.`;

const MAX_INPUT_BYTES = 16 * 1024 * 1024;
const MAX_INPUT_FILES = 500;

function readSqlInputs(paths: readonly string[]): SqlFileInput[] {
  const files: string[] = [];
  const walk = (path: string): void => {
    if (files.length >= MAX_INPUT_FILES) return;
    const st = statSync(path);
    if (st.isFile()) { if (/\.sql$/i.test(path)) files.push(path); return; }
    if (st.isDirectory()) for (const entry of readdirSync(path, { withFileTypes: true })) {
      if (["node_modules", ".git", "dist"].includes(entry.name)) continue;
      walk(join(path, entry.name));
    }
  };
  for (const target of paths) {
    try { walk(resolve(target)); } catch (e) { throw new UsageError(`cannot read SQL input ${target}: ${(e as Error).message}`); }
  }
  return [...new Set(files)].sort().map((path) => {
    const st = statSync(path);
    if (st.size > MAX_INPUT_BYTES) throw new UsageError(`SQL file ${path} exceeds ${MAX_INPUT_BYTES} bytes`);
    return { name: path, content: readFileSync(path, "utf8") };
  });
}

function readCatalog(path: string): LiveCatalogSnapshot {
  let content: string;
  try {
    const st = statSync(resolve(path));
    if (!st.isFile() || st.size > MAX_INPUT_BYTES) throw new Error(`file must be no larger than ${MAX_INPUT_BYTES} bytes`);
    content = readFileSync(resolve(path), "utf8");
  } catch (e) { throw new UsageError(`cannot read live catalog ${path}: ${(e as Error).message}`); }
  try { return JSON.parse(content) as LiveCatalogSnapshot; }
  catch (e) { throw new UsageError(`live catalog is not valid JSON: ${(e as Error).message}`); }
}

export async function anonCommand(scope: Scope, scopePath: string, guard: Guard, args: string[], say: (line: string) => void = out): Promise<number> {
  const [url, ...flags] = args;
  if (url === undefined || url.startsWith("--")) throw new UsageError("anon needs <scope.json> <https-url>");
  try {
    new URL(url);
  } catch {
    throw new UsageError(`anon needs a valid https URL, got: ${JSON.stringify(url.slice(0, 100))}`);
  }
  const recon: { maxRequests?: number; skipExposure?: boolean; skipSourceMaps?: boolean } = {};
  const anon: { maxRequests?: number; sampleRows?: number; endpoints?: boolean; guessTables?: boolean; extraTables: string[]; safePostRpcs?: string[] } = { extraTables: [] };
  const sqlPaths: string[] = [];
  let catalogPath: string | undefined;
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
    else if (f === "--sql") {
      const v = flags[++i];
      if (v === undefined || v === "") throw new UsageError("--sql needs a file or directory");
      sqlPaths.push(v);
    } else if (f === "--catalog") {
      const v = flags[++i];
      if (v === undefined || v === "") throw new UsageError("--catalog needs a JSON file");
      catalogPath = v;
    } else if (f === "--table") {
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

  const sqlFiles = readSqlInputs(sqlPaths);
  const repoFunctions = sqlFiles.length > 0 ? analyzeSqlFiles(sqlFiles).functions : [];
  const catalogFunctions = catalogPath !== undefined ? analyzeLiveCatalog(readCatalog(catalogPath)).functions : [];
  const evidenceFunctions = catalogPath !== undefined ? catalogFunctions : repoFunctions;
  const safeEvidenceNames = new Set(
    evidenceFunctions
      .filter((fn) => fn.schema.toLowerCase() === "public" && (fn.volatility === "STABLE" || fn.volatility === "IMMUTABLE") && fn.returnsRows === true)
      .map((fn) => fn.name.toLowerCase()),
  );
  const approvedNames = new Set((scope.read_only_post_rpcs ?? []).map((name) => name.toLowerCase()));
  anon.safePostRpcs = [...safeEvidenceNames].filter((name) => approvedNames.has(name));
  if ((scope.read_only_post_rpcs?.length ?? 0) > 0 && anon.safePostRpcs.length === 0) {
    say("RPC POST probes skipped: no scope-allowlisted RPC had STABLE/IMMUTABLE set-returning proof in the supplied SQL/catalog input.");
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
