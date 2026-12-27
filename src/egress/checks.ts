import { VERSION } from "../version.js";
import type { EgressFinding, EgressReport, OAuthGrantSnapshot, OutboundVendorEvent } from "./types.js";

const SECRET_FIELD_RE = /(?:password|passwd|secret|api_?key|access_?token|refresh_?token|id_?token|authorization|cookie|session_?id|jwt|bearer)/i;
const PII_FIELD_RE = /(?:email|phone|mobile|ssn|government_?id|passport|dob|birth|address|full_?name|ip_?address|credit_?card)/i;
const OVERBROAD_SCOPE_RE = /^(?:admin|\*:all|write:all|repo|mail\.readwrite|files\.readwrite\.all|directory\.readwrite\.all|offline_access|full_access)$/i;
const STALE_DAYS = 90;

export interface RunEgressOptions {
  vendorEvents?: readonly OutboundVendorEvent[];
  oauthGrants?: readonly OAuthGrantSnapshot[];
  now?: () => number;
}

export function runEgressAudit(opts: RunEgressOptions): EgressReport {
  const nowMs = (opts.now ?? Date.now)();
  const findings: EgressFinding[] = [];
  const notTested: string[] = [];
  let seq = 0;

  for (const ev of opts.vendorEvents ?? []) {
    const secretFields = ev.fields.filter((f) => SECRET_FIELD_RE.test(f));
    const piiFields = ev.fields.filter((f) => !SECRET_FIELD_RE.test(f) && PII_FIELD_RE.test(f));

    if (secretFields.length > 0) {
      findings.push({
        id: `egress.secret.${++seq}`,
        code: "vendor_receives_credential",
        severity: "critical",
        grade: "PROVEN",
        cwe: "CWE-200",
        object: `${ev.vendor} (${ev.destination})`,
        title: `Third-party vendor "${ev.vendor}" receives credential/token field(s): ${secretFields.join(", ")}`,
        detail: `Outbound payload metadata indicates authentication or secret fields are transmitted to ${ev.destination}.`,
        remediation: "Strip all tokens, session IDs, cookies, and secret fields before sending telemetry, replay, or support payloads. Rotate exposed tokens.",
      });
    }
    if (piiFields.length > 0) {
      findings.push({
        id: `egress.pii.${++seq}`,
        code: "vendor_receives_pii",
        severity: "medium",
        grade: "PROVEN",
        cwe: "CWE-359",
        object: `${ev.vendor} (${ev.destination})`,
        title: `Third-party vendor "${ev.vendor}" receives PII field(s): ${piiFields.join(", ")}`,
        detail: `Outbound payload metadata indicates personal data (${piiFields.join(", ")}) leaves to ${ev.destination}.`,
        remediation: "Minimize vendor egress to opaque internal IDs and mask sensitive fields in analytics/session-replay/support SDKs.",
      });
    }
  }

  for (const grant of opts.oauthGrants ?? []) {
    const broad = grant.scopes.filter((s) => OVERBROAD_SCOPE_RE.test(s.trim()));
    if (broad.length > 0) {
      findings.push({
        id: `egress.oauth.scope.${++seq}`,
        code: "oauth_overbroad_scope",
        severity: "high",
        grade: "TRACED",
        cwe: "CWE-250",
        object: grant.appName,
        title: `Connected OAuth app "${grant.appName}" holds broad scope(s): ${broad.join(", ")}`,
        detail: "Over-broad OAuth scopes expand blast radius if the third-party vendor is compromised.",
        remediation: "Reduce OAuth scopes to least privilege and revoke unnecessary write/offline grants.",
      });
    }
    if (grant.lastUsedDate) {
      const lastMs = Date.parse(grant.lastUsedDate);
      if (Number.isFinite(lastMs)) {
        const ageDays = Math.floor((nowMs - lastMs) / 86_400_000);
        if (ageDays > STALE_DAYS) {
          findings.push({
            id: `egress.oauth.stale.${++seq}`,
            code: "oauth_stale_grant",
            severity: "medium",
            grade: "TRACED",
            cwe: "CWE-269",
            object: grant.appName,
            title: `Stale OAuth grant for "${grant.appName}" (${ageDays} days since last use)`,
            detail: "Unused connected-app grants remain viable targets for third-party supply-chain token theft.",
            remediation: "Revoke stale OAuth integrations that are no longer actively required.",
          });
        }
      }
    }
  }

  if ((opts.vendorEvents?.length ?? 0) === 0) {
    notTested.push("No observed third-party outbound payload metadata was supplied (browser capture required for live egress).");
  }
  if ((opts.oauthGrants?.length ?? 0) === 0) {
    notTested.push("No connected OAuth app grant snapshot was supplied.");
  }

  const count = (sev: EgressFinding["severity"]) => findings.filter((f) => f.severity === sev).length;

  return {
    schema: 1,
    tool: `stranger-test ${VERSION}`,
    generatedAt: new Date(nowMs).toISOString(),
    summary: {
      vendorEventsChecked: opts.vendorEvents?.length ?? 0,
      oauthGrantsChecked: opts.oauthGrants?.length ?? 0,
      findings: findings.length,
      critical: count("critical"),
      high: count("high"),
      medium: count("medium"),
      low: count("low"),
    },
    findings,
    notTested,
  };
}

export function summarizeEgress(r: EgressReport): string {
  const lines = [
    `egress            ${r.summary.vendorEventsChecked} vendor event(s), ${r.summary.oauthGrantsChecked} OAuth grant(s), ${r.summary.findings} finding(s) (critical:${r.summary.critical}, high:${r.summary.high}, medium:${r.summary.medium}, low:${r.summary.low})`,
  ];
  for (const f of r.findings.slice(0, 15)) {
    lines.push(`  [${f.severity.toUpperCase()}] ${f.title} (${f.object})`);
  }
  for (const n of r.notTested) lines.push(`  not tested        ${n}`);
  return lines.join("\n");
}
