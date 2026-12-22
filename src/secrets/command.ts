import { readdirSync, readFileSync, renameSync, statSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { ExitCode, UsageError } from "../errors.js";
import { createRedactor } from "../redact.js";
import { runSecrets, summarizeSecrets } from "./run.js";
import type { GitHistoryEntry, SecretsReport, TextInputFile } from "./types.js";

const out = (line: string): void => void process.stdout.write(`${line}\n`);
const MAX_FILE_BYTES = 16 * 1024 * 1024;
const MAX_FILES = 500;
const TEXT_EXT = /\.(?:[cm]?[jt]sx?|json|env|ya?ml|toml|txt|md|sql|sh|ini|cfg|conf|xml|html|py|go|rb|java|php|cs|rs|tfvars?)$/i;

export const SECRETS_USAGE = `  stranger-test secrets <scope.json> [--bundle <file-or-dir>]... [--repo <file-or-dir>]... [--history <json-file>] [--out <file>]`;
export const SECRETS_DESCRIPTION = `secrets   Phase 9 secret exposure scanner (offline): scans public JS bundles, repo files, and exported git history
          JSON for secret-class credentials while suppressing expected publishable keys (anon, sb_publishable_, pk_live_).
          Only 12-char SHA-256 fingerprints are written to disk — never raw secret values.`;

function collectText(targetPath: string, label: string): TextInputFile[] {
  const full = resolve(targetPath);
  let st;
  try { st = statSync(full); } catch (e) { throw new UsageError(`cannot read ${label} ${full}: ${(e as Error).message}`); }
  const files: string[] = [];
  const walk = (p: string): void => {
    if (files.length >= MAX_FILES) return;
    const s = statSync(p);
    if (s.isFile()) {
      if (TEXT_EXT.test(p) || /\.env(?:\.|$)/i.test(p)) files.push(p);
      return;
    }
    if (s.isDirectory()) {
      for (const e of readdirSync(p, { withFileTypes: true })) {
        if (e.name === "node_modules" || e.name === ".git" || e.name === "dist") continue;
        walk(join(p, e.name));
      }
    }
  };
  if (st.isFile()) files.push(full);
  else walk(full);

  return files.sort().map((filePath) => {
    if (statSync(filePath).size > MAX_FILE_BYTES) throw new UsageError(`${label} file ${filePath} exceeds ${MAX_FILE_BYTES} bytes`);
    return { name: filePath, content: readFileSync(filePath, "utf8") };
  });
}

export function writeSecretsReportFile(path: string, report: SecretsReport): void {
  const target = resolve(path);
  const tmp = `${target}.${process.pid}.tmp`;
  writeFileSync(tmp, `${JSON.stringify(report, null, 2)}\n`, { mode: 0o600 });
  renameSync(tmp, target);
}

export async function secretsCommand(
  scopePath: string,
  args: string[],
  ownerTerms: readonly string[] = [],
  say: (line: string) => void = out,
): Promise<number> {
  const bundlePaths: string[] = [];
  const repoPaths: string[] = [];
  let historyPath: string | undefined;
  let outPath = `${resolve(scopePath)}.secrets.json`;

  for (let i = 0; i < args.length; i++) {
    const f = args[i]!;
    if (f === "--bundle") {
      const v = args[++i];
      if (v === undefined || v === "") throw new UsageError("--bundle needs a file or directory");
      bundlePaths.push(v);
    } else if (f === "--repo") {
      const v = args[++i];
      if (v === undefined || v === "") throw new UsageError("--repo needs a file or directory");
      repoPaths.push(v);
    } else if (f === "--history") {
      const v = args[++i];
      if (v === undefined || v === "") throw new UsageError("--history needs a JSON file");
      historyPath = v;
    } else if (f === "--out") {
      const v = args[++i];
      if (v === undefined || v === "") throw new UsageError("--out needs a file name");
      outPath = resolve(v);
    } else throw new UsageError(`unknown option for secrets: ${f}`);
  }

  const bundleFiles = bundlePaths.flatMap((p) => collectText(p, "bundle"));
  const repoFiles = repoPaths.flatMap((p) => collectText(p, "repo"));
  let historyEntries: GitHistoryEntry[] | undefined;
  if (historyPath !== undefined) {
    try {
      const parsed: unknown = JSON.parse(readFileSync(resolve(historyPath), "utf8"));
      if (!Array.isArray(parsed)) throw new Error("expected an array of { commit, date, patch }");
      historyEntries = parsed as GitHistoryEntry[];
    } catch (e) {
      throw new UsageError(`invalid history JSON ${historyPath}: ${(e as Error).message}`);
    }
  }

  const redactor = createRedactor({ extraTerms: [...ownerTerms] });
  const report = runSecrets({
    redactor,
    ...(bundleFiles.length > 0 ? { bundleFiles } : {}),
    ...(repoFiles.length > 0 ? { repoFiles } : {}),
    ...(historyEntries !== undefined ? { historyEntries } : {}),
  });

  writeSecretsReportFile(outPath, report);
  say(summarizeSecrets(report));
  say(`report            ${outPath}`);
  return ExitCode.OK;
}
