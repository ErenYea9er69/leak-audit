import { readdirSync, readFileSync, renameSync, statSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import type { AnonReport } from "../anon/types.js";
import { ExitCode, UsageError } from "../errors.js";
import { createRedactor } from "../redact.js";
import type { LiveCatalogSnapshot } from "./catalog.js";
import { runInternals, summarizeInternals } from "./run.js";
import type { InternalsReport, SourceFileInput, SqlFileInput } from "./types.js";

const out = (line: string): void => void process.stdout.write(`${line}\n`);
const MAX_FILE_BYTES = 16 * 1024 * 1024;
const MAX_FILES = 500;

export const INTERNALS_USAGE = `  stranger-test internals <scope.json> [--advisor <file>] [--sql <file-or-dir>]... [--server <file-or-dir>]...
                                       [--catalog <live-pg-catalog.json>] [--schema <name>] [--anon-report <file>] [--out <file>]`;

export const INTERNALS_DESCRIPTION = `internals Phase 7 Supabase internals audit: ingests Security Advisor JSON (0007/0010/0013), audits repository SQL and
          server/Edge Function code, and accepts a deployed PostgreSQL catalog snapshot via --catalog. Generate that JSON by
          running LIVE_CATALOG_SQL from src/internals/catalog.ts inside a READ ONLY transaction against the deployed database.
          The snapshot is manually supplied and remains TRACED evidence; without it, production drift cannot be ruled out.`;

function collectFiles(targetPath: string, exts: RegExp, label: string): { name: string; content: string }[] {
  const full = resolve(targetPath);
  let st;
  try {
    st = statSync(full);
  } catch (e) {
    throw new UsageError(`cannot read ${label} ${full}: ${(e as Error).message}`);
  }
  const files: string[] = [];
  const walk = (p: string): void => {
    if (files.length >= MAX_FILES) return;
    const s = statSync(p);
    if (s.isFile()) {
      if (exts.test(p)) files.push(p);
      return;
    }
    if (s.isDirectory()) {
      for (const entry of readdirSync(p, { withFileTypes: true })) {
        if (entry.name === "node_modules" || entry.name === ".git" || entry.name === "dist") continue;
        walk(join(p, entry.name));
      }
    }
  };
  if (st.isFile()) files.push(full);
  else walk(full);

  return files.sort().map((filePath) => {
    const size = statSync(filePath).size;
    if (size > MAX_FILE_BYTES) throw new UsageError(`${label} file ${filePath} exceeds ${MAX_FILE_BYTES} bytes`);
    return { name: filePath, content: readFileSync(filePath, "utf8") };
  });
}

function readJson<T>(path: string, label: string): T {
  const full = resolve(path);
  let size: number;
  try {
    size = statSync(full).size;
  } catch (e) {
    throw new UsageError(`cannot read ${label} ${full}: ${(e as Error).message}`);
  }
  if (size > MAX_FILE_BYTES) throw new UsageError(`${label} exceeds ${MAX_FILE_BYTES} bytes`);
  try {
    return JSON.parse(readFileSync(full, "utf8")) as T;
  } catch (e) {
    throw new UsageError(`${label} is not valid JSON: ${(e as Error).message}`);
  }
}

export function writeInternalsReportFile(path: string, report: InternalsReport): void {
  const target = resolve(path);
  const tmp = `${target}.${process.pid}.tmp`;
  writeFileSync(tmp, `${JSON.stringify(report, null, 2)}\n`, { mode: 0o600 });
  renameSync(tmp, target);
}

export async function internalsCommand(
  scopePath: string,
  args: string[],
  ownerTerms: readonly string[] = [],
  say: (line: string) => void = out,
): Promise<number> {
  let advisorPath: string | undefined;
  const sqlPaths: string[] = [];
  const serverPaths: string[] = [];
  const exposedSchemas: string[] = [];
  let catalogPath: string | undefined;
  let anonReportPath: string | undefined;
  let outPath = `${resolve(scopePath)}.internals.json`;

  for (let i = 0; i < args.length; i++) {
    const f = args[i]!;
    if (f === "--advisor") {
      const v = args[++i];
      if (v === undefined || v === "") throw new UsageError("--advisor needs a file name");
      advisorPath = v;
    } else if (f === "--sql") {
      const v = args[++i];
      if (v === undefined || v === "") throw new UsageError("--sql needs a file or directory");
      sqlPaths.push(v);
    } else if (f === "--server") {
      const v = args[++i];
      if (v === undefined || v === "") throw new UsageError("--server needs a file or directory");
      serverPaths.push(v);
    } else if (f === "--catalog") {
      const v = args[++i];
      if (v === undefined || v === "") throw new UsageError("--catalog needs a JSON file");
      catalogPath = v;
    } else if (f === "--schema") {
      const v = args[++i];
      if (v === undefined || !/^[a-z_][a-z0-9_]{0,62}$/i.test(v)) throw new UsageError("--schema needs a valid schema name");
      exposedSchemas.push(v.toLowerCase());
    } else if (f === "--anon-report") {
      const v = args[++i];
      if (v === undefined || v === "") throw new UsageError("--anon-report needs a file name");
      anonReportPath = v;
    } else if (f === "--out") {
      const v = args[++i];
      if (v === undefined || v === "") throw new UsageError("--out needs a file name");
      outPath = resolve(v);
    } else throw new UsageError(`unknown option for internals: ${f}`);
  }

  const advisorOutput = advisorPath === undefined ? undefined : readJson<unknown>(advisorPath, "advisor JSON");
  const sqlFiles: SqlFileInput[] = sqlPaths.flatMap((p) => collectFiles(p, /\.sql$/i, "SQL"));
  const serverFiles: SourceFileInput[] = serverPaths.flatMap((p) => collectFiles(p, /\.(?:[cm]?[jt]sx?)$/i, "server source"));
  const anonReport = anonReportPath === undefined ? undefined : readJson<AnonReport>(anonReportPath, "Phase 4 report");
  const redactor = createRedactor({ extraTerms: [...ownerTerms] });

  const liveCatalog = catalogPath === undefined ? undefined : readJson<LiveCatalogSnapshot>(catalogPath, "live catalog JSON");
  const report = runInternals({
    redactor,
    ...(advisorOutput !== undefined ? { advisorOutput } : {}),
    ...(sqlFiles.length > 0 ? { sqlFiles } : {}),
    ...(serverFiles.length > 0 ? { serverFiles } : {}),
    ...(exposedSchemas.length > 0 ? { exposedSchemas } : {}),
    ...(liveCatalog !== undefined ? { liveCatalog } : {}),
    ...(anonReport !== undefined ? { anonReport } : {}),
  });

  writeInternalsReportFile(outPath, report);
  say(summarizeInternals(report));
  say(`report            ${outPath}`);
  return ExitCode.OK;
}
