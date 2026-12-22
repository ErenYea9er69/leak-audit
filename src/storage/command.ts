import { readdirSync, readFileSync, renameSync, statSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { ExitCode, UsageError } from "../errors.js";
import type { SqlFileInput } from "../internals/types.js";
import { createRedactor } from "../redact.js";
import { runStorage, summarizeStorage } from "./run.js";
import type { StorageReport } from "./types.js";

const out = (line: string): void => void process.stdout.write(`${line}\n`);
const MAX_FILE_BYTES = 16 * 1024 * 1024;

export const STORAGE_USAGE = `  stranger-test storage <scope.json> [--sql <file-or-dir>]... [--signed-url <url>]... [--out <file>]`;
export const STORAGE_DESCRIPTION = `storage   Phase 8 storage policy review (R) and signed-URL TTL/guessability analysis.
          Reviews storage.buckets and storage.objects SQL policies for public buckets, missing folder-ownership rules,
          missing WITH CHECK, and broad SELECT access.`;

function collectSql(targetPath: string): SqlFileInput[] {
  const full = resolve(targetPath);
  let st;
  try { st = statSync(full); } catch (e) { throw new UsageError(`cannot read SQL ${full}: ${(e as Error).message}`); }
  const files: string[] = [];
  const walk = (p: string): void => {
    const s = statSync(p);
    if (s.isFile()) { if (/\.sql$/i.test(p)) files.push(p); return; }
    if (s.isDirectory()) for (const e of readdirSync(p, { withFileTypes: true })) if (e.name !== "node_modules" && e.name !== ".git") walk(join(p, e.name));
  };
  if (st.isFile()) files.push(full);
  else walk(full);
  return files.sort().map((filePath) => {
    if (statSync(filePath).size > MAX_FILE_BYTES) throw new UsageError(`SQL file ${filePath} exceeds ${MAX_FILE_BYTES} bytes`);
    return { name: filePath, content: readFileSync(filePath, "utf8") };
  });
}

export function writeStorageReportFile(path: string, report: StorageReport): void {
  const target = resolve(path);
  const tmp = `${target}.${process.pid}.tmp`;
  writeFileSync(tmp, `${JSON.stringify(report, null, 2)}\n`, { mode: 0o600 });
  renameSync(tmp, target);
}

export async function storageCommand(
  scopePath: string,
  args: string[],
  ownerTerms: readonly string[] = [],
  say: (line: string) => void = out,
): Promise<number> {
  const sqlPaths: string[] = [];
  const signedUrls: string[] = [];
  let outPath = `${resolve(scopePath)}.storage.json`;

  for (let i = 0; i < args.length; i++) {
    const f = args[i]!;
    if (f === "--sql") {
      const v = args[++i];
      if (v === undefined || v === "") throw new UsageError("--sql needs a file or directory");
      sqlPaths.push(v);
    } else if (f === "--signed-url") {
      const v = args[++i];
      if (v === undefined || v === "") throw new UsageError("--signed-url needs a URL");
      signedUrls.push(v);
    } else if (f === "--out") {
      const v = args[++i];
      if (v === undefined || v === "") throw new UsageError("--out needs a file name");
      outPath = resolve(v);
    } else throw new UsageError(`unknown option for storage: ${f}`);
  }

  const sqlFiles = sqlPaths.flatMap(collectSql);
  const redactor = createRedactor({ extraTerms: [...ownerTerms] });
  const report = await runStorage({
    redactor,
    ...(sqlFiles.length > 0 ? { sqlFiles } : {}),
    ...(signedUrls.length > 0 ? { signedUrls } : {}),
  });

  writeStorageReportFile(outPath, report);
  say(summarizeStorage(report));
  say(`report            ${outPath}`);
  return ExitCode.OK;
}
