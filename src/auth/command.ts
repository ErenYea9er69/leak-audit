import { readdirSync, readFileSync, renameSync, statSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { ExitCode, UsageError } from "../errors.js";
import type { Guard } from "../guard.js";
import { createLedger } from "../ledger.js";
import { createRecorder } from "../recorder.js";
import { createRedactor } from "../redact.js";
import type { Scope } from "../scope.js";
import type { AuthSourceFile } from "./checks.js";
import { runAuth, summarizeAuth } from "./run.js";
import type { AuthReport } from "./types.js";

const out = (line: string): void => void process.stdout.write(`${line}\n`);
const MAX_FILE_BYTES = 16 * 1024 * 1024;
const MAX_FILES = 500;
const SRC_EXT = /\.(?:[cm]?[jt]sx?)$/i;

export const AUTH_USAGE = `  stranger-test auth <scope.json> [--bundle <file-or-dir>]... [--server <file-or-dir>]...
                                  [--inspect-url <https-url>]... [--rate-limit-url <https-url>]...
                                  [--rate-limit-attempts N] [--out <file>]`;
export const AUTH_DESCRIPTION = `auth      Phase 10 auth & session checks: scans JS bundles/server code offline and optionally runs live
          cookie, cache-header, and bounded GET rate-limit probes when --inspect-url / --rate-limit-url are passed.`;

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
  live?: { scope: Scope; guard: Guard },
): Promise<number> {
  const bundlePaths: string[] = [];
  const serverPaths: string[] = [];
  const inspectUrls: string[] = [];
  const rateLimitUrls: string[] = [];
  let rateLimitAttempts: number | undefined;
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
    } else if (f === "--inspect-url") {
      const v = args[++i];
      if (v === undefined || !v.startsWith("https://")) throw new UsageError("--inspect-url needs an https URL");
      inspectUrls.push(v);
    } else if (f === "--rate-limit-url") {
      const v = args[++i];
      if (v === undefined || !v.startsWith("https://")) throw new UsageError("--rate-limit-url needs an https URL");
      rateLimitUrls.push(v);
    } else if (f === "--rate-limit-attempts") {
      const v = args[++i];
      if (v === undefined || !/^\d{1,2}$/.test(v) || Number(v) < 2 || Number(v) > 10) {
        throw new UsageError("--rate-limit-attempts needs a whole number from 2 to 10");
      }
      rateLimitAttempts = Number(v);
    } else if (f === "--out") {
      const v = args[++i];
      if (v === undefined || v === "") throw new UsageError("--out needs a file name");
      outPath = resolve(v);
    } else throw new UsageError(`unknown option for auth: ${f}`);
  }

  const bundleFiles = bundlePaths.flatMap((p) => collectSources(p, "bundle"));
  const serverFiles = serverPaths.flatMap((p) => collectSources(p, "server"));
  const redactor = createRedactor({ extraTerms: [...ownerTerms] });
  const wantLive = live !== undefined && (inspectUrls.length > 0 || rateLimitUrls.length > 0);
  const ledger = wantLive ? createLedger(live.scope, { dir: `${resolve(scopePath)}.evidence`, redactor }) : undefined;
  const recorder = wantLive && ledger !== undefined ? createRecorder(live.guard, ledger) : undefined;
  const report = await runAuth({
    redactor,
    ...(bundleFiles.length > 0 ? { bundleFiles } : {}),
    ...(serverFiles.length > 0 ? { serverFiles } : {}),
    ...(inspectUrls.length > 0 ? { inspectUrls } : {}),
    ...(rateLimitUrls.length > 0 ? { rateLimitUrls } : {}),
    ...(rateLimitAttempts !== undefined ? { rateLimitAttempts } : {}),
    ...(wantLive && recorder !== undefined && ledger !== undefined ? { guard: live.guard, recorder, ledger } : {}),
  });

  writeAuthReportFile(outPath, report);
  say(summarizeAuth(report));
  say(`report            ${outPath}`);
  return ExitCode.OK;
}
