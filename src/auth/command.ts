import { readdirSync, readFileSync, renameSync, statSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { ExitCode, UsageError } from "../errors.js";
import { createRedactor } from "../redact.js";
import type { AuthSourceFile } from "./checks.js";
import { runAuth, summarizeAuth } from "./run.js";
import type { AuthReport } from "./types.js";

const out = (line: string): void => void process.stdout.write(`${line}\n`);
const MAX_FILE_BYTES = 16 * 1024 * 1024;
const MAX_FILES = 500;
const SRC_EXT = /\.(?:[cm]?[jt]sx?)$/i;

export const AUTH_USAGE = `  stranger-test auth <scope.json> [--bundle <file-or-dir>]... [--server <file-or-dir>]... [--out <file>]`;
export const AUTH_DESCRIPTION = `auth      Phase 10 auth & session checks (offline): scans JS bundles for tokens in Web Storage and server code
          for JWT decode-without-verify, unsafe alg/exp options, user_metadata trust, and middleware-only auth gaps.`;

function collectSources(targetPath: string, label: string): AuthSourceFile[] {
  const full = resolve(targetPath);
  let st;
  try { st = statSync(full); } catch (e) { throw new UsageError(`cannot read ${label} ${full}: ${(e as Error).message}`); }
  const files: string[] = [];
  const walk = (p: string): void => {
    if (files.length >= MAX_FILES) return;
    const s = statSync(p);
    if (s.isFile()) { if (SRC_EXT.test(p)) files.push(p); return; }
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

export function writeAuthReportFile(path: string, report: AuthReport): void {
  const target = resolve(path);
  const tmp = `${target}.${process.pid}.tmp`;
  writeFileSync(tmp, `${JSON.stringify(report, null, 2)}\n`, { mode: 0o600 });
  renameSync(tmp, target);
}

export async function authCommand(
  scopePath: string,
  args: string[],
  ownerTerms: readonly string[] = [],
  say: (line: string) => void = out,
): Promise<number> {
  const bundlePaths: string[] = [];
  const serverPaths: string[] = [];
  let outPath = `${resolve(scopePath)}.auth.json`;

  for (let i = 0; i < args.length; i++) {
    const f = args[i]!;
    if (f === "--bundle") {
      const v = args[++i];
      if (v === undefined || v === "") throw new UsageError("--bundle needs a file or directory");
      bundlePaths.push(v);
    } else if (f === "--server") {
      const v = args[++i];
      if (v === undefined || v === "") throw new UsageError("--server needs a file or directory");
      serverPaths.push(v);
    } else if (f === "--out") {
      const v = args[++i];
      if (v === undefined || v === "") throw new UsageError("--out needs a file name");
      outPath = resolve(v);
    } else throw new UsageError(`unknown option for auth: ${f}`);
  }

  const bundleFiles = bundlePaths.flatMap((p) => collectSources(p, "bundle"));
  const serverFiles = serverPaths.flatMap((p) => collectSources(p, "server"));
  const redactor = createRedactor({ extraTerms: [...ownerTerms] });
  const report = await runAuth({
    redactor,
    ...(bundleFiles.length > 0 ? { bundleFiles } : {}),
    ...(serverFiles.length > 0 ? { serverFiles } : {}),
  });

  writeAuthReportFile(outPath, report);
  say(summarizeAuth(report));
  say(`report            ${outPath}`);
  return ExitCode.OK;
}
