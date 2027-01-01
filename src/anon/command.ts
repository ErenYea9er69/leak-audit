import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, resolve } from "node:path";
import { ExitCode, StrangerTestError, UsageError } from "../errors.js";
import type { Guard } from "../guard.js";
import { createLedger } from "../ledger.js";
import { createRecorder } from "../recorder.js";
import { createRedactor } from "../redact.js";
import { ReconAbort } from "../recon/fetcher.js";
import { summarize, writeInventoryFile, type Handoff, type Inventory } from "../recon/inventory.js";
import { runRecon } from "../recon/recon.js";
import type { Scope } from "../scope.js";
import { VERSION } from "../version.js";
import { analyzeSqlFiles } from "../internals/sql.js";
import { analyzeLiveCatalog, type LiveCatalogSnapshot } from "../internals/catalog.js";
import type { SqlFileInput } from "../internals/types.js";
import { readValidatedPublishableKey, validateSupabaseProjectUrl } from "./key-env.js";
import { summarizeAnon, writeAnonReportFile } from "./report.js";
import { runAnon } from "./run.js";

// `stranger-test anon`: Big Mode anonymous-access check.
// Runs recon + anon in one process so publishable keys stay in memory only (disk inventory holds fingerprints).
// Also supports direct Supabase backend checks via --anon-key-env NAME without requiring a separate mode.

const out = (line: string): void => void process.stdout.write(`${line}\n`);

function intFlag(name: string, v: string | undefined, min: number, max: number): number {
  if (v === undefined || !/^\d{1,6}$/.test(v) || Number(v) < min || Number(v) > max) throw new UsageError(`${name} needs a whole number from ${min} to ${max}`);
  return Number(v);
}

export const ANON_USAGE = `  stranger-test anon <scope.json> <https-url> [--max-requests N] [--recon-requests N]
                                              [--table <name>]... [--guess-tables] [--endpoints]
                                              [--anon-key-env NAME] [--supabase <ref>]
                                              [--sql <file-or-dir>]... [--catalog <json>]
                                              [--no-exposure] [--no-source-maps]
                                              [--out <file>] [--inventory-out <file>]`;

export const ANON_DESCRIPTION = `anon      Run recon, then ask each backend table and function the app's code names for its data the way a stranger would:
          the publishable key and no session. PostgREST table reads are GET, limit 1; detected Supabase pg_graphql uses a
          bounded POST selecting __typename only, with a limit of 1. RPC POST runs only when the owner scope allowlists the name and
          SQL/catalog evidence proves STABLE or IMMUTABLE plus a set-returning function. Server Actions remain untested.
          Reports per-resource evidence, never row values, and a curl reproduction. A rejected key stops the run.
          --anon-key-env supplies a validated publishable Supabase key (secret keys and user tokens are refused) for direct
          Supabase checks inside Big Mode. --table adds a known table; --guess-tables tries common table names.`;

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

function buildDirectSupabaseInput(
  ref: string,
  origin: string,
  key: { value: string; format: "sb_publishable" | "jwt"; fingerprint: string; envName: string },
  nowMs: number,
): { inventory: Inventory; handoff: Handoff } {
  const inventory: Inventory = {
    schema: 1,
    tool: `stranger-test ${VERSION}`,
    target: { url: origin, host: new URL(origin).hostname },
    startedAt: new Date(nowMs).toISOString(),
    finishedAt: new Date(nowMs).toISOString(),
    complete: false,
    requests: { attempted: 0, cap: 0, skipped: {} },
    page: { url: origin, status: null, contentType: "", redirects: 0 },
    stack: [],
    backends: {
      supabase: [{
        ref,
        url: origin,
        customDomainSuspected: false,
        scope: "in_scope",
        pairing: ["only-project"],
        refMismatch: false,
        publishableKeys: [{
          format: key.format,
          class: "publishable",
          fingerprint: key.fingerprint,
          length: key.value.length,
          where: `environment variable ${key.envName}`,
        }],
      }],
      firebase: [],
      apis: [],
    },
    thirdPartyKeys: [],
    secretClassKeys: [],
    otherJwtCount: 0,
    scripts: { fetched: [], notFetched: [], externalHosts: [] },
    sourceMaps: [],
    routes: { pages: [], apiPaths: [], serverActions: [], graphql: [], robotsDisallow: [], sitemap: { urls: 0, samePathCount: 0, foreignHosts: 0 } },
    resources: [],
    exposure: [],
    notTested: [
      "Direct Supabase backend check did not crawl an application frontend or browser traffic.",
      "Any common table names tried via --guess-tables remain labelled as guesses until verified by SQL/catalog evidence.",
      "No deployed schema inventory, Storage bucket list, or Edge Function list was crawled from frontend code.",
    ],
  };
  const handoff: Handoff = {
    supabase: [{ ref, url: origin, keys: [{ value: key.value, format: key.format, fingerprint: key.fingerprint }], scope: "in_scope" }],
    firebase: [],
    apiBases: [],
  };
  return { inventory, handoff };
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
  const anon: { maxRequests?: number; endpoints?: boolean; guessTables?: boolean; extraTables: string[]; safePostRpcs?: string[] } = { extraTables: [] };
  const sqlPaths: string[] = [];
  let catalogPath: string | undefined;
  let anonKeyEnv: string | undefined;
  let supabaseRef: string | undefined;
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
    else if (f === "--anon-key-env") {
      const v = flags[++i];
      if (v === undefined || !/^[A-Z_][A-Z0-9_]{0,127}$/.test(v)) throw new UsageError("--anon-key-env needs an uppercase environment variable name");
      anonKeyEnv = v;
    } else if (f === "--supabase") {
      const v = flags[++i];
      if (v === undefined || !/^[a-z]{20}$/.test(v)) throw new UsageError("--supabase must be a 20-letter lowercase project ref");
      supabaseRef = v;
    } else if (f === "--sql") {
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

  const ledger = createLedger(scope, { dir: `${resolve(scopePath)}.evidence` });
  const recorder = createRecorder(guard, ledger);
  const redactor = createRedactor({ extraTerms: [scope.authorization.owner_name, scope.emergency_contact.name] });

  const parsedUrl = new URL(url);
  const isDirectSupabaseUrl = /^[a-z]{20}\.supabase\.co$/.test(parsedUrl.hostname.toLowerCase());
  let inventory: Inventory;
  let handoff: Handoff;

  if (isDirectSupabaseUrl && anonKeyEnv !== undefined) {
    const validated = validateSupabaseProjectUrl(url);
    if (!scope.targets.supabase_projects.includes(validated.ref)) {
      throw new UsageError(`Supabase project ${validated.ref} is not listed in ${resolve(scopePath)}; update the scope first`);
    }
    const envKey = readValidatedPublishableKey(validated.ref, anonKeyEnv);
    const direct = buildDirectSupabaseInput(validated.ref, validated.origin, envKey, Date.now());
    inventory = direct.inventory;
    handoff = direct.handoff;
    writeInventoryFile(inventoryPath, inventory);
    say(`supabase   direct Big Mode check for ${validated.ref} using validated key from ${anonKeyEnv}`);
  } else {
    let recced;
    try {
      recced = await runRecon({ guard, recorder, redactor, target: url, ...recon });
    } catch (e) {
      if (e instanceof ReconAbort) throw new StrangerTestError(e.code, e.message);
      throw e;
    }
    inventory = recced.inventory;
    handoff = recced.handoff;
    writeInventoryFile(inventoryPath, inventory);
    say(summarize(inventory));
    say(`inventory  ${inventoryPath}`);
    if (!inventory.complete) {
      say("recon stopped early, so the anonymous-access test was not run");
      return ExitCode[inventory.aborted?.code as keyof typeof ExitCode] ?? ExitCode.INTERNAL;
    }

    if (anonKeyEnv !== undefined) {
      const targetRef = supabaseRef ?? scope.targets.supabase_projects[0] ?? inventory.backends.supabase.find((p) => p.scope === "in_scope")?.ref;
      if (targetRef === undefined) {
        throw new UsageError("--anon-key-env requires an in-scope Supabase project (--supabase <ref> or in scope.targets.supabase_projects)");
      }
      if (!scope.targets.supabase_projects.includes(targetRef)) {
        throw new UsageError(`Supabase project ${targetRef} is not listed in ${resolve(scopePath)}; update the scope first`);
      }
      const envKey = readValidatedPublishableKey(targetRef, anonKeyEnv);
      const existing = handoff.supabase.find((p) => p.ref === targetRef);
      const entry = { value: envKey.value, format: envKey.format, fingerprint: envKey.fingerprint };
      if (existing !== undefined) {
        if (!existing.keys.some((k) => k.fingerprint === entry.fingerprint)) existing.keys.push(entry);
      } else {
        handoff.supabase.push({ ref: targetRef, url: `https://${targetRef}.supabase.co`, keys: [entry], scope: "in_scope" });
      }
    }
  }

  let report;
  try {
    report = await runAnon({ guard, recorder, redactor, inventory, handoff, ledger, ...anon });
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
  const refused = report.projects.some((p) => p.keyControl?.status === "rejected") && report.summary.tested === 0;
  if (refused) throw new StrangerTestError("TRANSPORT", "the server rejected the publishable key, so nothing was read; the report says which project");
  return ExitCode.OK;
}
