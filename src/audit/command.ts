import { existsSync } from "node:fs";
import { resolve } from "node:path";
import { anonCommand } from "../anon/command.js";
import { authCommand } from "../auth/command.js";
import { ExitCode, StrangerTestError, UsageError } from "../errors.js";
import type { Guard } from "../guard.js";
import { internalsCommand } from "../internals/command.js";
import { isolateCommand } from "../isolation/command.js";
import { createLedger } from "../ledger.js";
import { createRecorder } from "../recorder.js";
import { createRedactor } from "../redact.js";
import { ReconAbort } from "../recon/fetcher.js";
import { summarize, writeInventoryFile } from "../recon/inventory.js";
import { runRecon } from "../recon/recon.js";
import { reportCommand } from "../report/command.js";
import type { Scope } from "../scope.js";
import { storageCommand } from "../storage/command.js";
import { webCommand } from "../web/command.js";

export const AUDIT_USAGE = `  stranger-test audit <https-url> [--supabase <ref>] [--isolation <file>] [--catalog <file>] [--sql <path>]
                                  [--bucket <name>]... [--guess-tables] [--format html|md|json] [--out <file>]`;

export const AUDIT_DESCRIPTION = `audit     One-command leak audit (before login + after login). No owner/contract fields required.
          Excludes GitHub/repo and payment tests. Runs every phase whose input is provided:
          recon, web, auth, anon (--supabase), isolate (--isolation), storage (--supabase + --bucket),
          internals (--catalog/--sql), and builds one unified report.`;

export interface AuditCommandOptions {
  scope: Scope;
  scopePath: string;
  guard: Guard;
  targetUrl: string;
  supabaseRef?: string;
  args: string[];
  say?: (line: string) => void;
}

export async function auditCommand(opts: AuditCommandOptions): Promise<number> {
  const { scope, scopePath, guard, targetUrl, supabaseRef } = opts;
  const say = opts.say ?? ((line: string) => void process.stdout.write(`${line}\n`));

  let isolationPath: string | undefined;
  let catalogPath: string | undefined;
  const sqlPaths: string[] = [];
  const buckets: string[] = [];
  let guessTables = false;
  let format: "html" | "md" | "json" = "html";
  let outPath: string | undefined;

  for (let i = 0; i < opts.args.length; i++) {
    const f = opts.args[i]!;
    if (f === "--supabase") {
      // Parsed earlier in CLI when constructing the scope; skip value here.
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

  // 1. Before-login: Recon (public files, source maps, keys, routes, stack)
  const inventoryPath = `${base}.inventory.json`;
  await runPhase("recon", async () => {
    const ledger = createLedger(scope, { dir: evidenceDir });
    const recorder = createRecorder(guard, ledger);
    const redactor = createRedactor({ extraTerms: ownerTerms });
    const result = await runRecon({ guard, recorder, redactor, target: targetUrl });
    writeInventoryFile(inventoryPath, result.inventory);
    say(summarize(result.inventory));
    if (existsSync(inventoryPath)) reportArgs.push("--inventory", inventoryPath);
  });

  // 2. Before-login: Web posture (headers, CORS, cookie flags, banners)
  const webPath = `${base}.web.json`;
  await runPhase("web", async () => {
    const ledger = createLedger(scope, { dir: evidenceDir });
    const recorder = createRecorder(guard, ledger);
    await webCommand(scope, scopePath, guard, recorder, [targetUrl, "--out", webPath], say);
    if (existsSync(webPath)) reportArgs.push("--web", webPath);
  });

  // 3. Before-login: Auth & session live inspection (cookies, cache headers)
  const authPath = `${base}.auth.json`;
  await runPhase("auth", async () => {
    await authCommand(scopePath, ["--inspect-url", targetUrl, "--out", authPath], ownerTerms, say, { scope, guard });
    if (existsSync(authPath)) reportArgs.push("--auth", authPath);
  });

  // 4. Database anonymous access (when --supabase <ref> is supplied)
  const effectiveRef = supabaseRef ?? scope.targets.supabase_projects[0];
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
    skipped.push("anon (pass --supabase <ref>)");
  }

  // 5. After-login: Two-account isolation (A/B IDOR, tenant boundary, role bypass)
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

  // 6. Storage exposure (when --supabase <ref> and --bucket <name> are supplied)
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

  // 7. Database internals (RLS/grants/functions from catalog or SQL)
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

  // 8. Unified report
  say(`\n=== report ===`);
  await reportCommand(scope, scopePath, reportArgs, say);

  say(`\naudit complete`);
  say(`  ran               ${ran.join(", ") || "none"}`);
  say(`  skipped           ${skipped.join("; ")}`);
  return ExitCode.OK;
}
