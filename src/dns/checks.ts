import { VERSION } from "../version.js";
import type { DnsFinding, DnsReport, DnsSnapshot } from "./types.js";

const TAKEOVER_SUFFIXES = [
  ".github.io",
  ".herokuapp.com",
  ".azurewebsites.net",
  ".s3.amazonaws.com",
  ".cloudfront.net",
  ".vercel.app",
  ".netlify.app",
  ".fly.dev",
  ".onrender.com",
];

export function analyzeDnsSnapshot(snapshot: DnsSnapshot, nowMs: number = Date.now()): DnsReport {
  const findings: DnsFinding[] = [];
  const notTested: string[] = [];
  let seq = 0;

  const push = (f: Omit<DnsFinding, "id">): void => {
    findings.push({ id: `dns.${++seq}`, ...f });
  };

  if (snapshot.txt !== undefined) {
    const spf = snapshot.txt.find((r) => r.trim().toLowerCase().startsWith("v=spf1"));
    if (!spf) {
      push({
        code: "missing_spf",
        severity: "low",
        grade: "PROVEN",
        cwe: "CWE-290",
        object: snapshot.domain,
        title: "SPF TXT record is missing",
        detail: `No v=spf1 record was observed for ${snapshot.domain}. Mail receivers cannot verify authorized sending servers.`,
        remediation: "Publish an SPF TXT record enumerating authorized mail senders and ending with `-all` (or `~all` during rollout).",
      });
    } else if (/\+all\b/i.test(spf)) {
      push({
        code: "spf_permits_all",
        severity: "medium",
        grade: "PROVEN",
        cwe: "CWE-290",
        object: snapshot.domain,
        title: "SPF record permits every sender (+all)",
        detail: "The SPF policy ends with `+all`, allowing any server to pass SPF checks for this domain.",
        remediation: "Replace `+all` with `-all` after confirming every legitimate sending IP/include.",
      });
    } else if (/~all\b/i.test(spf)) {
      push({
        code: "spf_softfail_only",
        severity: "info",
        grade: "PROVEN",
        cwe: "CWE-290",
        object: snapshot.domain,
        title: "SPF record uses softfail (~all)",
        detail: "Unauthorized senders are marked as softfail rather than hardfail.",
        remediation: "Move to `-all` once DMARC reports confirm all legitimate senders are listed.",
      });
    }
  } else {
    notTested.push("SPF TXT records were not queried.");
  }

  if (snapshot.dmarc !== undefined) {
    const dmarc = snapshot.dmarc.find((r) => r.trim().toLowerCase().startsWith("v=dmarc1"));
    if (!dmarc) {
      push({
        code: "missing_dmarc",
        severity: "low",
        grade: "PROVEN",
        cwe: "CWE-290",
        object: `_dmarc.${snapshot.domain}`,
        title: "DMARC record is missing",
        detail: `No v=DMARC1 record was observed at _dmarc.${snapshot.domain}.`,
        remediation: "Publish a DMARC record starting with `v=DMARC1; p=none; rua=mailto:...` and progress to `p=quarantine` or `p=reject`.",
      });
    } else if (/(?:^|;)\s*p\s*=\s*none\b/i.test(dmarc)) {
      push({
        code: "dmarc_monitor_only",
        severity: "low",
        grade: "PROVEN",
        cwe: "CWE-290",
        object: `_dmarc.${snapshot.domain}`,
        title: "DMARC policy is monitor-only (p=none)",
        detail: "Spoofed messages failing SPF/DKIM are not quarantined or rejected.",
        remediation: "Review aggregate reports and move DMARC policy from `p=none` to `p=quarantine` or `p=reject`.",
      });
    }
  } else {
    notTested.push("DMARC TXT records were not queried.");
  }

  if (snapshot.caa !== undefined) {
    if (snapshot.caa.length === 0) {
      push({
        code: "missing_caa",
        severity: "info",
        grade: "PROVEN",
        cwe: "CWE-295",
        object: snapshot.domain,
        title: "CAA record is absent",
        detail: "No DNS Certification Authority Authorization record restricts which CAs may issue certificates for this domain.",
        remediation: "Add CAA records permitting only your chosen certificate authorities.",
      });
    }
  } else {
    notTested.push("CAA records were not queried.");
  }

  if (snapshot.cnames !== undefined) {
    for (const c of snapshot.cnames) {
      if (c.resolves) continue;
      const lower = c.target.toLowerCase();
      const knownTakeover = TAKEOVER_SUFFIXES.some((s) => lower.endsWith(s));
      push({
        code: "dangling_cname",
        severity: knownTakeover ? "high" : "medium",
        grade: knownTakeover ? "LEAD" : "TRACED",
        cwe: "CWE-350",
        object: c.host,
        title: `Dangling CNAME points to unresolved target (${c.target})`,
        detail: knownTakeover
          ? `${c.host} points to ${c.target} (a hosted platform suffix commonly susceptible to subdomain takeover) and does not resolve.`
          : `${c.host} points to ${c.target}, which did not resolve. Verify whether the target resource was decommissioned.`,
        remediation: "Remove the stale CNAME record or reclaim the target hostname before an attacker registers it. Check AI agent egress allowlists for this domain.",
      });
    }
  } else {
    notTested.push("Subdomain CNAME takeover checks were not supplied.");
  }

  if (snapshot.tls !== undefined) {
    const expiryMs = Date.parse(snapshot.tls.validTo);
    if (Number.isFinite(expiryMs)) {
      const daysLeft = Math.floor((expiryMs - nowMs) / 86_400_000);
      if (daysLeft < 0) {
        push({
          code: "tls_expired",
          severity: "high",
          grade: "PROVEN",
          cwe: "CWE-298",
          object: snapshot.domain,
          title: `TLS certificate expired (${snapshot.tls.validTo})`,
          detail: `The observed certificate expired ${Math.abs(daysLeft)} day(s) ago.`,
          remediation: "Renew and deploy a valid TLS certificate immediately and verify automated renewal.",
        });
      } else if (daysLeft < 14) {
        push({
          code: "tls_expiring_soon",
          severity: "medium",
          grade: "PROVEN",
          cwe: "CWE-298",
          object: snapshot.domain,
          title: `TLS certificate expires in ${daysLeft} day(s)`,
          detail: `Certificate validTo: ${snapshot.tls.validTo}.`,
          remediation: "Verify automated certificate renewal before expiry.",
        });
      }
    }
    if (snapshot.tls.authorized === false) {
      push({
        code: "tls_untrusted",
        severity: "high",
        grade: "PROVEN",
        cwe: "CWE-295",
        object: snapshot.domain,
        title: "TLS certificate chain did not validate",
        detail: `TLS validation error: ${snapshot.tls.authorizationError ?? "untrusted certificate"}.`,
        remediation: "Serve a complete certificate chain issued by a trusted CA matching the requested hostname.",
      });
    }
    if (snapshot.tls.protocol && /^(?:TLSv1(?:\.0|\.1)?|SSLv\d(?:\.\d)?)$/i.test(snapshot.tls.protocol.trim())) {
      push({
        code: "tls_weak_protocol",
        severity: "medium",
        grade: "PROVEN",
        cwe: "CWE-327",
        object: snapshot.domain,
        title: `Weak TLS protocol negotiated (${snapshot.tls.protocol})`,
        detail: "Deprecated TLS/SSL protocol versions expose sessions to downgrade and cryptographic weaknesses.",
        remediation: "Disable TLS 1.0/1.1 and allow only TLS 1.2 and TLS 1.3.",
      });
    }
  } else {
    notTested.push("TLS certificate and protocol inspection was not run.");
  }

  const count = (sev: DnsFinding["severity"]) => findings.filter((f) => f.severity === sev).length;

  return {
    schema: 1,
    tool: `stranger-test ${VERSION}`,
    generatedAt: new Date(nowMs).toISOString(),
    domain: snapshot.domain,
    summary: {
      findings: findings.length,
      critical: count("critical"),
      high: count("high"),
      medium: count("medium"),
      low: count("low"),
      info: count("info"),
    },
    findings,
    notTested,
  };
}

export function summarizeDns(r: DnsReport): string {
  const lines = [
    `dns               ${r.domain}: ${r.summary.findings} finding(s) (critical:${r.summary.critical}, high:${r.summary.high}, medium:${r.summary.medium}, low:${r.summary.low}, info:${r.summary.info})`,
  ];
  for (const f of r.findings.slice(0, 15)) {
    lines.push(`  [${f.severity.toUpperCase()}] ${f.title} (${f.object})`);
  }
  for (const n of r.notTested) lines.push(`  not tested        ${n}`);
  return lines.join("\n");
}
