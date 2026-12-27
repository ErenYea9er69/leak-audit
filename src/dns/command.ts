import { readFileSync, renameSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { ExitCode, UsageError } from "../errors.js";
import { analyzeDnsSnapshot, summarizeDns } from "./checks.js";
import { collectLiveDnsSnapshot } from "./live.js";
import type { DnsSnapshot } from "./types.js";

export const DNS_USAGE = `  stranger-test dns <scope.json> (--live <domain> | --snapshot <dns-snapshot.json>) [--subdomain <host>]... [--out <file>]`;

export const DNS_DESCRIPTION = `dns       Analyze DNS mail-auth (SPF/DMARC), CAA, dangling CNAME, and TLS certificate metadata using live
          read-only DNS/TLS queries (--live) or a supplied JSON snapshot (--snapshot).`;

export async function dnsCommand(
  scopePath: string,
  args: string[],
  say: (line: string) => void = (line) => void process.stdout.write(`${line}\n`),
): Promise<number> {
  let snapshotPath: string | undefined;
  let liveDomain: string | undefined;
  const subdomains: string[] = [];
  let outPath: string | undefined;

  for (let i = 0; i < args.length; i++) {
    const f = args[i]!;
    if (f === "--snapshot") {
      const p = args[++i];
      if (!p) throw new UsageError("--snapshot needs a JSON file path");
      snapshotPath = p;
    } else if (f === "--live") {
      const d = args[++i];
      if (!d) throw new UsageError("--live needs a domain name");
      liveDomain = d;
    } else if (f === "--subdomain") {
      const s = args[++i];
      if (!s) throw new UsageError("--subdomain needs a hostname");
      subdomains.push(s);
    } else if (f === "--out") {
      const p = args[++i];
      if (!p) throw new UsageError("--out needs a file path");
      outPath = resolve(p);
    } else throw new UsageError(`unknown option for dns: ${f}`);
  }

  let snapshot: DnsSnapshot;
  if (liveDomain) {
    snapshot = await collectLiveDnsSnapshot({ domain: liveDomain, subdomains });
  } else if (snapshotPath) {
    try {
      snapshot = JSON.parse(readFileSync(resolve(snapshotPath), "utf8")) as DnsSnapshot;
    } catch (e) {
      throw new UsageError(`cannot read DNS snapshot ${snapshotPath}: ${(e as Error).message}`);
    }
  } else {
    throw new UsageError("dns needs --live <domain> or --snapshot <dns-snapshot.json>");
  }

  const report = analyzeDnsSnapshot(snapshot);
  const target = outPath ?? `${resolve(scopePath)}.dns.json`;
  const tmp = `${target}.${process.pid}.tmp`;
  writeFileSync(tmp, `${JSON.stringify(report, null, 2)}\n`, { mode: 0o600 });
  renameSync(tmp, target);

  say(summarizeDns(report));
  say(`written           ${target}`);
  return ExitCode.OK;
}
