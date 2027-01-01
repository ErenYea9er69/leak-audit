import { readdirSync, readFileSync, renameSync, statSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { ExitCode, UsageError } from "../errors.js";
import { readValidatedPublishableKey } from "../anon/key-env.js";
import type { Guard } from "../guard.js";
import type { SqlFileInput } from "../internals/types.js";
import { createLedger } from "../ledger.js";
import { createRecorder } from "../recorder.js";
import { createRedactor } from "../redact.js";
import type { Scope } from "../scope.js";
import { runStorage, summarizeStorage, type StorageProbeTarget } from "./run.js";
import type { StorageReport } from "./types.js";

const out = (line: string): void => void process.stdout.write(`${line}\n`);
const MAX_FILE_BYTES = 16 * 1024 * 1024;

export const STORAGE_USAGE = `  stranger-test storage <scope.json> [--sql <file-or-dir>]... [--signed-url <url>]...
                                     [--project-ref <ref>] [--bucket <name>]... [--private-path <bucket:path>]...
                                     [--anon-key-env <ENV>] [--out <file>]`;
export const STORAGE_DESCRIPTION = `storage   Phase 8 storage policy review (R), signed-URL TTL/guessability analysis, and live bucket/object probes
          (via read-only POST /storage/v1/object/list and GET object fetches when --project-ref and --bucket are passed).`;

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
  live?: { scope: Scope; guard: Guard },
): Promise<number> {
  const sqlPaths: string[] = [];
  const signedUrls: string[] = [];
  const buckets: StorageProbeTarget[] = [];
  let projectRef: string | undefined;
  let anonKeyEnv = "ANON_KEY";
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
    } else if (f === "--project-ref") {
      const v = args[++i];
      if (v === undefined || !/^[a-z]{20}$/.test(v)) throw new UsageError("--project-ref needs a 20-letter Supabase project ref");
      projectRef = v;
    } else if (f === "--bucket") {
      const v = args[++i];
      if (v === undefined || v === "") throw new UsageError("--bucket needs a bucket name");
      buckets.push({ bucket: v });
    } else if (f === "--private-path") {
      const v = args[++i];
      const colon = v?.indexOf(":") ?? -1;
      if (v === undefined || colon <= 0) throw new UsageError("--private-path needs <bucket>:<object-path>");
      buckets.push({ bucket: v.slice(0, colon), privatePath: v.slice(colon + 1) });
    } else if (f === "--anon-key-env") {
      const v = args[++i];
      if (v === undefined || !/^[A-Z_][A-Z0-9_]{0,63}$/.test(v)) throw new UsageError("--anon-key-env needs an uppercase env var name");
      anonKeyEnv = v;
    } else if (f === "--out") {
      const v = args[++i];
      if (v === undefined || v === "") throw new UsageError("--out needs a file name");
      outPath = resolve(v);
    } else throw new UsageError(`unknown option for storage: ${f}`);
  }

  const sqlFiles = sqlPaths.flatMap(collectSql);
  const redactor = createRedactor({ extraTerms: [...ownerTerms] });
  const rawAnonKey = process.env[anonKeyEnv]?.trim();
  const anonKey =
    rawAnonKey !== undefined && rawAnonKey.length > 0 && projectRef !== undefined
      ? readValidatedPublishableKey(projectRef, anonKeyEnv).value
      : rawAnonKey || undefined;
  const ledger = live !== undefined && projectRef !== undefined && buckets.length > 0 ? createLedger(live.scope, { dir: `${resolve(scopePath)}.evidence`, redactor }) : undefined;
  const recorder = live !== undefined && ledger !== undefined ? createRecorder(live.guard, ledger) : undefined;
  const report = await runStorage({
    redactor,
    ...(sqlFiles.length > 0 ? { sqlFiles } : {}),
    ...(signedUrls.length > 0 ? { signedUrls } : {}),
    ...(buckets.length > 0 ? { buckets } : {}),
    ...(projectRef !== undefined ? { projectRef } : {}),
    ...(anonKey !== undefined ? { anonKey } : {}),
    ...(live !== undefined && recorder !== undefined && ledger !== undefined ? { guard: live.guard, recorder, ledger } : {}),
  });

  writeStorageReportFile(outPath, report);
  say(summarizeStorage(report));
  say(`report            ${outPath}`);
  return ExitCode.OK;
}
