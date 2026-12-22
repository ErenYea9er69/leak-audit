import { readFileSync, renameSync, statSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { ExitCode, StrangerTestError, UsageError } from "../errors.js";
import type { Guard } from "../guard.js";
import { loadIsolationConfig } from "../isolation/config.js";
import { createLedger } from "../ledger.js";
import { createRecorder } from "../recorder.js";
import { createRedactor } from "../redact.js";
import type { AnonReport } from "../anon/types.js";
import type { Scope } from "../scope.js";
import { runMassAssignment, summarizeMassAssignment } from "./run.js";
import type { MassAssignmentReport } from "./types.js";

const out = (line: string): void => void process.stdout.write(`${line}\n`);
const MAX_INPUT_BYTES = 32 * 1024 * 1024;

export const MASS_ASSIGNMENT_USAGE = `  stranger-test mass-assignment <scope.json> <isolation.json> [--anon-report <file>] [--ui-bundle <file>]... [--max-requests N] [--out <file>]`;
export const MASS_ASSIGNMENT_DESCRIPTION = `mass-assignment  Phase 6 update-only property injection against existing, owner-verified canary rows.
                  Every write and cleanup request passes through the scope guard and evidence ledger.`;

function integerFlag(name: string, value: string | undefined): number {
  if (value === undefined || !/^\d{1,4}$/.test(value) || Number(value) < 1 || Number(value) > 2000) {
    throw new UsageError(`${name} needs a whole number from 1 to 2000`);
  }
  return Number(value);
}

function readJsonFile<T>(path: string, label: string): T {
  let size: number;
  try {
    size = statSync(path).size;
  } catch (e) {
    throw new UsageError(`cannot read ${label} ${path}: ${(e as Error).message}`);
  }
  if (size > MAX_INPUT_BYTES) throw new UsageError(`${label} is larger than ${MAX_INPUT_BYTES} bytes`);
  try {
    return JSON.parse(readFileSync(path, "utf8")) as T;
  } catch (e) {
    throw new UsageError(`${label} is not valid JSON: ${(e as Error).message}`);
  }
}

function writeReport(path: string, report: MassAssignmentReport): void {
  const target = resolve(path);
  const tmp = `${target}.${process.pid}.tmp`;
  try {
    writeFileSync(tmp, `${JSON.stringify(report, null, 2)}\n`, { flag: "wx", mode: 0o600 });
    renameSync(tmp, target);
  } catch (e) {
    throw new UsageError(`cannot write Phase 6 report ${target}: ${(e as Error).message}`);
  }
}

export async function massAssignmentCommand(
  scope: Scope,
  scopePath: string,
  guard: Guard,
  args: string[],
  say: (line: string) => void = out,
): Promise<number> {
  const [configPath, ...flags] = args;
  if (configPath === undefined || configPath.startsWith("--")) throw new UsageError("mass-assignment needs <scope.json> <isolation.json>");
  let anonReportPath: string | undefined;
  const uiBundlePaths: string[] = [];
  let maxRequests: number | undefined;
  let outPath = `${resolve(scopePath)}.mass-assignment.json`;
  for (let i = 0; i < flags.length; i++) {
    const f = flags[i]!;
    if (f === "--anon-report") {
      const v = flags[++i];
      if (v === undefined || v === "") throw new UsageError("--anon-report needs a file name");
      anonReportPath = resolve(v);
    } else if (f === "--ui-bundle") {
      const v = flags[++i];
      if (v === undefined || v === "") throw new UsageError("--ui-bundle needs a file name");
      uiBundlePaths.push(resolve(v));
    } else if (f === "--max-requests") maxRequests = integerFlag(f, flags[++i]);
    else if (f === "--out") {
      const v = flags[++i];
      if (v === undefined || v === "") throw new UsageError("--out needs a file name");
      outPath = resolve(v);
    } else throw new UsageError(`unknown option for mass-assignment: ${f}`);
  }

  const config = loadIsolationConfig(resolve(configPath));
  const anonReport = anonReportPath === undefined ? undefined : readJsonFile<AnonReport>(anonReportPath, "Phase 4 report");
  const uiBundles = uiBundlePaths.map((path) => {
    let size: number;
    try { size = statSync(path).size; }
    catch (e) { throw new UsageError(`cannot read UI bundle ${path}: ${(e as Error).message}`); }
    if (size > MAX_INPUT_BYTES) throw new UsageError(`UI bundle ${path} is larger than ${MAX_INPUT_BYTES} bytes`);
    return { name: path, content: readFileSync(path, "utf8") };
  });
  const redactor = createRedactor({ extraTerms: [scope.authorization.owner_name, scope.emergency_contact.name] });
  const ledger = createLedger(scope, { redactor });
  let report: MassAssignmentReport;
  try {
    report = await runMassAssignment({
      guard,
      recorder: createRecorder(guard, ledger),
      redactor,
      scope,
      config,
      ledger,
      ...(anonReport !== undefined ? { anonReport } : {}),
      ...(uiBundles.length > 0 ? { uiBundles } : {}),
      ...(maxRequests !== undefined ? { maxRequests } : {}),
    });
  } catch (e) {
    if (e instanceof StrangerTestError) throw e;
    throw e;
  }
  writeReport(outPath, report);
  say(summarizeMassAssignment(report));
  say(`report            ${outPath}`);
  say(`evidence          ${ledger.dir} (run verify to check the ledger)`);
  if (!report.complete || report.results.some((r) => r.cleanup === "failed")) return ExitCode.INTERNAL;
  return ExitCode.OK;
}
