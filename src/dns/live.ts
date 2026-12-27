import { lookup, resolveCaa, resolveCname, resolveMx, resolveTxt } from "node:dns/promises";
import * as tls from "node:tls";
import type { DnsSnapshot } from "./types.js";

export interface LiveDnsOptions {
  domain: string;
  /** Optional extra subdomains (e.g. from recon/CT) to check for dangling CNAMEs. */
  subdomains?: readonly string[];
  timeoutMs?: number;
}

async function withTimeout<T>(promise: Promise<T>, ms: number, fallback: T): Promise<T> {
  let timer: NodeJS.Timeout | undefined;
  try {
    return await Promise.race([
      promise.catch(() => fallback),
      new Promise<T>((resolve) => {
        timer = setTimeout(() => resolve(fallback), ms);
      }),
    ]);
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
}

async function inspectTls(domain: string, timeoutMs: number): Promise<DnsSnapshot["tls"] | undefined> {
  return new Promise((resolve) => {
    const socket = tls.connect(
      {
        host: domain,
        port: 443,
        servername: domain,
        rejectUnauthorized: false,
      },
      () => {
        try {
          const cert = socket.getPeerCertificate();
          const protocol = socket.getProtocol() ?? undefined;
          const authorized = socket.authorized;
          const authorizationError = socket.authorizationError ? String(socket.authorizationError) : undefined;
          socket.end();
          if (!cert || !cert.valid_to) {
            resolve(undefined);
            return;
          }
          resolve({
            validTo: new Date(cert.valid_to).toISOString(),
            ...(protocol !== undefined ? { protocol } : {}),
            authorized,
            ...(authorizationError !== undefined ? { authorizationError } : {}),
          });
        } catch {
          socket.destroy();
          resolve(undefined);
        }
      },
    );
    socket.setTimeout(timeoutMs, () => {
      socket.destroy();
      resolve(undefined);
    });
    socket.on("error", () => {
      socket.destroy();
      resolve(undefined);
    });
  });
}

/**
 * Collects live DNS (TXT/SPF, DMARC, CAA, MX, CNAME) and TLS certificate metadata using Node built-ins.
 * Strictly read-only, public DNS/443 metadata only.
 */
export async function collectLiveDnsSnapshot(opts: LiveDnsOptions): Promise<DnsSnapshot> {
  const domain = opts.domain.trim().toLowerCase().replace(/\.$/, "");
  const timeoutMs = opts.timeoutMs ?? 5000;

  const [txtRaw, dmarcRaw, caaRaw, mxRaw, tlsInfo] = await Promise.all([
    withTimeout(resolveTxt(domain), timeoutMs, [] as string[][]),
    withTimeout(resolveTxt(`_dmarc.${domain}`), timeoutMs, [] as string[][]),
    withTimeout(resolveCaa(domain), timeoutMs, [] as { issue?: string; issuewild?: string }[]),
    withTimeout(resolveMx(domain), timeoutMs, [] as { exchange: string; priority: number }[]),
    inspectTls(domain, timeoutMs),
  ]);

  const cnames: NonNullable<DnsSnapshot["cnames"]> = [];
  const hosts = [...new Set([domain, ...(opts.subdomains ?? []).map((s) => s.toLowerCase().replace(/\.$/, ""))])].slice(0, 20);
  for (const host of hosts) {
    const targets = await withTimeout(resolveCname(host), timeoutMs, [] as string[]);
    for (const target of targets) {
      const resolved = await withTimeout(
        lookup(target).then(() => true).catch(() => false),
        timeoutMs,
        false,
      );
      cnames.push({ host, target, resolves: resolved });
    }
  }

  return {
    domain,
    txt: txtRaw.map((parts) => parts.join("")),
    dmarc: dmarcRaw.map((parts) => parts.join("")),
    caa: caaRaw.map((r) => r.issue ?? r.issuewild ?? "").filter(Boolean),
    mx: mxRaw.map((r) => ({ exchange: r.exchange, priority: r.priority })),
    ...(cnames.length > 0 ? { cnames } : {}),
    ...(tlsInfo !== undefined ? { tls: tlsInfo } : {}),
  };
}
