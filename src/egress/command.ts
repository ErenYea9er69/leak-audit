import { readFileSync, renameSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { ExitCode, UsageError } from "../errors.js";
import { runEgressAudit, summarizeEgress } from "./checks.js";
import type { OAuthGrantSnapshot, OutboundVendorEvent } from "./types.js";

export const EGRESS_USAGE = `  stranger-test egress <scope.json> [--events <vendor-events.json>] [--oauth <oauth-grants.json>] [--out <file>]`;

export const EGRESS_DESCRIPTION = `egress    Audit third-party outbound payload metadata (PII/token leakage to analytics/support/replay vendors)
          and connected OAuth app scopes/staleness.`;

export async function egressCommand(
  scopePath: string,
  args: string[],
  say: (line: string) => void = (line) => void process.stdout.write(`${line}\n`),
): Promise<number> {
  let vendorEvents: OutboundVendorEvent[] = [];
  let oauthGrants: OAuthGrantSnapshot[] = [];
  let outPath: string | undefined;

  for (let i = 0; i < args.length; i++) {
    const f = args[i]!;
    if (f === "--events") {
      const p = args[++i];
      if (!p) throw new UsageError("--events needs a JSON file path");
      try {
        vendorEvents = JSON.parse(readFileSync(resolve(p), "utf8")) as OutboundVendorEvent[];
      } catch (e) {
        throw new UsageError(`cannot read vendor events ${p}: ${(e as Error).message}`);
      }
    } else if (f === "--oauth") {
      const p = args[++i];
      if (!p) throw new UsageError("--oauth needs a JSON file path");
      try {
        oauthGrants = JSON.parse(readFileSync(resolve(p), "utf8")) as OAuthGrantSnapshot[];
      } catch (e) {
        throw new UsageError(`cannot read OAuth grants ${p}: ${(e as Error).message}`);
      }
    } else if (f === "--out") {
      const p = args[++i];
      if (!p) throw new UsageError("--out needs a file path");
      outPath = resolve(p);
    } else throw new UsageError(`unknown option for egress: ${f}`);
  }

  const report = runEgressAudit({ vendorEvents, oauthGrants });
  const target = outPath ?? `${resolve(scopePath)}.egress.json`;
  const tmp = `${target}.${process.pid}.tmp`;
  writeFileSync(tmp, `${JSON.stringify(report, null, 2)}\n`, { mode: 0o600 });
  renameSync(tmp, target);

  say(summarizeEgress(report));
  say(`written           ${target}`);
  return ExitCode.OK;
}
