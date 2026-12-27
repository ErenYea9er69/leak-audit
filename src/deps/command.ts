import { readFileSync, renameSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { ExitCode, UsageError } from "../errors.js";
import { runDeps, summarizeDeps } from "./scan.js";
import type { AdvisoryRecord } from "./types.js";

export const DEPS_USAGE = `  stranger-test deps <scope.json> [--package-json <f>] [--lockfile <f>] [--workflow <f>] [--source <f>] [--advisories <f>] [--out <file>]`;

export const DEPS_DESCRIPTION = `deps      Offline dependency, lifecycle-script, Next.js middleware-auth, and GitHub Actions supply-chain check.
          Matches parsed lockfile versions against a supplied OSV/KEV advisory JSON snapshot.`;

export async function depsCommand(
  scopePath: string,
  args: string[],
  say: (line: string) => void = (line) => void process.stdout.write(`${line}\n`),
): Promise<number> {
  const packageJsons: { name: string; content: string }[] = [];
  const lockfiles: { name: string; content: string }[] = [];
  const workflows: { name: string; content: string }[] = [];
  const sourceFiles: { name: string; content: string }[] = [];
  let advisories: AdvisoryRecord[] = [];
  let outPath: string | undefined;

  const readText = (p: string, label: string): string => {
    try {
      return readFileSync(resolve(p), "utf8");
    } catch (e) {
      throw new UsageError(`cannot read ${label} ${p}: ${(e as Error).message}`);
    }
  };

  for (let i = 0; i < args.length; i++) {
    const f = args[i]!;
    if (f === "--package-json") {
      const p = args[++i];
      if (!p) throw new UsageError("--package-json needs a file path");
      packageJsons.push({ name: p, content: readText(p, "package.json") });
    } else if (f === "--lockfile") {
      const p = args[++i];
      if (!p) throw new UsageError("--lockfile needs a file path");
      lockfiles.push({ name: p, content: readText(p, "lockfile") });
    } else if (f === "--workflow") {
      const p = args[++i];
      if (!p) throw new UsageError("--workflow needs a file path");
      workflows.push({ name: p, content: readText(p, "workflow") });
    } else if (f === "--source") {
      const p = args[++i];
      if (!p) throw new UsageError("--source needs a file path");
      sourceFiles.push({ name: p, content: readText(p, "source file") });
    } else if (f === "--advisories") {
      const p = args[++i];
      if (!p) throw new UsageError("--advisories needs a file path");
      try {
        advisories = JSON.parse(readText(p, "advisories JSON")) as AdvisoryRecord[];
      } catch (e) {
        throw new UsageError(`invalid advisories JSON ${p}: ${(e as Error).message}`);
      }
    } else if (f === "--out") {
      const p = args[++i];
      if (!p) throw new UsageError("--out needs a file path");
      outPath = resolve(p);
    } else throw new UsageError(`unknown option for deps: ${f}`);
  }

  const report = runDeps({ packageJsons, lockfiles, workflows, sourceFiles, advisories });
  const target = outPath ?? `${resolve(scopePath)}.deps.json`;
  const tmp = `${target}.${process.pid}.tmp`;
  writeFileSync(tmp, `${JSON.stringify(report, null, 2)}\n`, { mode: 0o600 });
  renameSync(tmp, target);

  say(summarizeDeps(report));
  say(`written           ${target}`);
  return ExitCode.OK;
}
