import type { AuditReport } from "./types.js";

// Renders the redacted AuditReport as Markdown or self-contained print-ready HTML (no external assets).

function escHtml(s: string): string {
  return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}

function escMdCell(s: string): string {
  return s.replace(/\|/g, "\\|").replace(/\r?\n/g, " ");
}

export function renderMarkdown(r: AuditReport): string {
  const lines: string[] = [];
  lines.push(`# Stranger Test — Security Audit Report`);
  lines.push(``);
  lines.push(`Generated: ${r.generatedAt} · Tool: ${r.tool}`);
  lines.push(``);
  lines.push(`## Executive Summary`);
  lines.push(``);
  lines.push(`**Audit Status:** \`${r.auditStatus.toUpperCase()}\` · **Auth Requirement:** \`${r.authRequirement}\``);
  lines.push(``);
  lines.push(`**${r.executiveSummary.headline}**`);
  lines.push(``);
  lines.push(`- Confirmed vulnerabilities (PROVEN): **${r.checkBreakdown.confirmedVulnerabilities}**`);
  lines.push(`- Unverified potential findings (TRACED/LEAD/UNVERIFIED): **${r.checkBreakdown.unverifiedPotentialFindings}**`);
  lines.push(`- Stranger-readable resources: **${r.executiveSummary.strangerCanRead}**`);
  lines.push(`- Cross-account / tenant leaks: **${r.executiveSummary.crossAccountLeaks}**`);
  lines.push(`- Mass-assignment vulnerabilities: **${r.executiveSummary.massAssignmentVulns}**`);
  lines.push(`- Exposed secrets: **${r.executiveSummary.exposedSecrets}**`);
  lines.push(``);
  lines.push(`**Business impact:** ${r.executiveSummary.businessImpact}`);
  lines.push(``);
  lines.push(`## Check Breakdown`);
  lines.push(``);
  lines.push(`- **Completed checks (${r.checkBreakdown.completedChecks.length}):** ${r.checkBreakdown.completedChecks.length > 0 ? r.checkBreakdown.completedChecks.join(", ") : "none"}`);
  lines.push(`- **Failed checks (${r.checkBreakdown.failedChecks.length}):** ${r.checkBreakdown.failedChecks.length > 0 ? r.checkBreakdown.failedChecks.join(", ") : "none"}`);
  lines.push(`- **Blocked checks (${r.checkBreakdown.blockedChecks.length}):** ${r.checkBreakdown.blockedChecks.length > 0 ? r.checkBreakdown.blockedChecks.join(", ") : "none"}`);
  lines.push(`- **Checks not performed (${r.checkBreakdown.notPerformedChecks.length}):** ${r.checkBreakdown.notPerformedChecks.length > 0 ? r.checkBreakdown.notPerformedChecks.join(", ") : "none"}`);
  lines.push(``);
  lines.push(`> **Black-Box Coverage Caveat:** HTTP 403 on selected paths does not prove complete backend protection; HTTP 404 (missing resource) does not prove secure access control; exposed public identifiers are not vulnerabilities by themselves; WAF blocks are not authentication requirements; untested checks are not passed checks.`);
  if (r.nextSteps.length > 0) {
    lines.push(``);
    lines.push(`## Next Steps`);
    lines.push(``);
    for (const s of r.nextSteps) lines.push(`- ${s}`);
  }
  lines.push(``);
  lines.push(`## Findings (${r.counts.total})`);
  lines.push(``);
  if (r.findings.length === 0) {
    lines.push(`No findings recorded in the tested scope.`);
  } else {
    lines.push(`| ID | Severity | Grade | CWE | Phase | Object | Title |`);
    lines.push(`|---|---|---|---|---|---|---|`);
    for (const f of r.findings) {
      lines.push(`| ${f.id} | **${f.severity.toUpperCase()}** | ${f.grade} | ${f.cwe} | ${f.phase} | \`${escMdCell(f.object)}\` | ${escMdCell(f.title)} |`);
    }
    lines.push(``);
    for (const f of r.findings) {
      lines.push(`### ${f.id} — ${f.title}`);
      lines.push(`- **Severity:** ${f.severity.toUpperCase()}${f.hardCapApplied ? ` (hard cap: ${f.hardCapApplied})` : ""}`);
      lines.push(`- **Grade:** ${f.grade} · **CWE:** ${f.cwe} · **Auth required:** ${f.authRequired}`);
      lines.push(`- **Object:** \`${f.object}\`${f.rowCountEstimate !== undefined ? ` (~${f.rowCountEstimate} rows)` : ""}`);
      lines.push(`- **Impact:** ${f.impact}`);
      if (f.remediation) lines.push(`- **Remediation:** ${f.remediation}`);
      if (f.reproductionCurl) {
        lines.push(`- **Reproduction:**`);
        lines.push("```sh");
        lines.push(f.reproductionCurl);
        lines.push("```");
      }
      lines.push(``);
    }
  }
  lines.push(`## Not Tested`);
  lines.push(``);
  if (r.notTested.length === 0) lines.push(`Everything in scope was tested.`);
  else for (const n of r.notTested) lines.push(`- ${n}`);
  lines.push(``);
  lines.push(`## Scope Appendix`);
  lines.push(``);
  lines.push(`- **Authorized:** ${r.appendix.authorized ? "yes" : "no"} (confirmed ${r.appendix.authorizedAt})`);
  lines.push(`- **Window:** ${r.appendix.windowStart} to ${r.appendix.windowEnd}`);
  lines.push(`- **Environment:** ${r.appendix.environment}`);
  lines.push(`- **Allowed Actions:** ${r.appendix.allowedActions.join(", ")}`);
  lines.push(`- **Limits:** ${r.appendix.maxRequests} requests, ${r.appendix.maxRps}/s`);
  if (r.appendix.ledgerHead) {
    lines.push(`- **Evidence Ledger Head:** seq \`${r.appendix.ledgerHead.seq}\` · sha256 \`${r.appendix.ledgerHead.sha256}\``);
  }
  return `${lines.join("\n")}\n`;
}

export function renderHtml(r: AuditReport): string {
  const rows = r.findings
    .map(
      (f) => `<tr>
<td>${escHtml(f.id)}</td>
<td><strong>${escHtml(f.severity.toUpperCase())}</strong></td>
<td>${escHtml(f.grade)}</td>
<td>${escHtml(f.cwe)}</td>
<td><code>${escHtml(f.object)}</code></td>
<td>${escHtml(f.title)}</td>
</tr>`,
    )
    .join("\n");
  const detailCards = r.findings
    .map(
      (f) => `<article class="finding">
<h3>${escHtml(f.id)} &mdash; ${escHtml(f.title)}</h3>
<p><strong>Severity:</strong> ${escHtml(f.severity.toUpperCase())}${f.hardCapApplied ? ` (hard cap: ${escHtml(f.hardCapApplied)})` : ""} &middot; <strong>Grade:</strong> ${escHtml(f.grade)} &middot; <strong>CWE:</strong> ${escHtml(f.cwe)} &middot; <strong>Auth required:</strong> ${escHtml(f.authRequired)}</p>
<p><strong>Object:</strong> <code>${escHtml(f.object)}</code>${f.rowCountEstimate !== undefined ? ` (~${f.rowCountEstimate} rows)` : ""}</p>
<p><strong>Impact:</strong> ${escHtml(f.impact)}</p>
${f.remediation ? `<p><strong>Remediation:</strong> ${escHtml(f.remediation)}</p>` : ""}
${f.reproductionCurl ? `<pre><code>${escHtml(f.reproductionCurl)}</code></pre>` : ""}
</article>`,
    )
    .join("\n");
  const notTested = r.notTested.map((n) => `<li>${escHtml(n)}</li>`).join("\n");
  const ledger = r.appendix.ledgerHead
    ? `<li><strong>Evidence Ledger Head:</strong> seq ${r.appendix.ledgerHead.seq} &middot; <code>${escHtml(r.appendix.ledgerHead.sha256)}</code></li>`
    : "";
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Stranger Test Audit Report</title>
<style>
body { font-family: system-ui, -apple-system, sans-serif; color: #111; max-width: 960px; margin: 2rem auto; padding: 0 1.5rem; line-height: 1.5; }
h1, h2 { border-bottom: 1px solid #ddd; padding-bottom: .3rem; }
table { width: 100%; border-collapse: collapse; margin: 1rem 0; font-size: .92rem; }
th, td { border: 1px solid #ddd; padding: .45rem .6rem; text-align: left; vertical-align: top; }
th { background: #f5f5f5; }
code { background: #f4f4f4; padding: .1rem .3rem; border-radius: 3px; font-size: .88em; }
.summary { background: #fafafa; border: 1px solid #e5e5e5; padding: 1rem 1.2rem; border-radius: 6px; }
.finding { border: 1px solid #e5e5e5; border-radius: 6px; padding: .8rem 1.1rem; margin: .9rem 0; break-inside: avoid; }
pre { background: #f4f4f4; padding: .75rem; border-radius: 4px; overflow-x: auto; font-size: .85em; }
</style>
</head>
<body>
<h1>Stranger Test — Security Audit Report</h1>
<p>Generated: ${escHtml(r.generatedAt)} &middot; Tool: ${escHtml(r.tool)}</p>
<div class="summary">
<h2>Executive Summary</h2>
<p><strong>Audit Status:</strong> <code>${escHtml(r.auditStatus.toUpperCase())}</code> &middot; <strong>Auth Requirement:</strong> <code>${escHtml(r.authRequirement)}</code></p>
<p><strong>${escHtml(r.executiveSummary.headline)}</strong></p>
<ul>
<li>Confirmed vulnerabilities (PROVEN): <strong>${r.checkBreakdown.confirmedVulnerabilities}</strong></li>
<li>Unverified potential findings (TRACED/LEAD/UNVERIFIED): <strong>${r.checkBreakdown.unverifiedPotentialFindings}</strong></li>
<li>Stranger-readable resources: <strong>${r.executiveSummary.strangerCanRead}</strong></li>
<li>Cross-account / tenant leaks: <strong>${r.executiveSummary.crossAccountLeaks}</strong></li>
<li>Mass-assignment vulnerabilities: <strong>${r.executiveSummary.massAssignmentVulns}</strong></li>
<li>Exposed secrets: <strong>${r.executiveSummary.exposedSecrets}</strong></li>
</ul>
<p><strong>Business impact:</strong> ${escHtml(r.executiveSummary.businessImpact)}</p>
</div>
<h2>Check Breakdown</h2>
<ul>
<li><strong>Completed (${r.checkBreakdown.completedChecks.length}):</strong> ${escHtml(r.checkBreakdown.completedChecks.join(", ") || "none")}</li>
<li><strong>Failed (${r.checkBreakdown.failedChecks.length}):</strong> ${escHtml(r.checkBreakdown.failedChecks.join(", ") || "none")}</li>
<li><strong>Blocked (${r.checkBreakdown.blockedChecks.length}):</strong> ${escHtml(r.checkBreakdown.blockedChecks.join(", ") || "none")}</li>
<li><strong>Not Performed (${r.checkBreakdown.notPerformedChecks.length}):</strong> ${escHtml(r.checkBreakdown.notPerformedChecks.join(", ") || "none")}</li>
</ul>
<p><em>Black-Box Coverage Caveat:</em> HTTP 403 on selected paths does not prove complete backend protection; HTTP 404 (missing resource) does not prove secure access control; exposed public identifiers are not vulnerabilities by themselves; WAF blocks are not authentication requirements; untested checks are not passed checks.</p>
${r.nextSteps.length > 0 ? `<h2>Next Steps</h2><ul>${r.nextSteps.map((s) => `<li>${escHtml(s)}</li>`).join("\n")}</ul>` : ""}
<h2>Findings (${r.counts.total})</h2>
<table>
<thead><tr><th>ID</th><th>Severity</th><th>Grade</th><th>CWE</th><th>Object</th><th>Title</th></tr></thead>
<tbody>${rows}</tbody>
</table>
${detailCards}
<h2>Not Tested</h2>
<ul>${notTested}</ul>
<h2>Scope Appendix</h2>
<ul>
<li><strong>Authorized:</strong> ${r.appendix.authorized ? "yes" : "no"} (confirmed ${escHtml(r.appendix.authorizedAt)})</li>
<li><strong>Window:</strong> ${escHtml(r.appendix.windowStart)} to ${escHtml(r.appendix.windowEnd)}</li>
<li><strong>Environment:</strong> ${escHtml(r.appendix.environment)}</li>
<li><strong>Limits:</strong> ${r.appendix.maxRequests} requests, ${r.appendix.maxRps}/s</li>
${ledger}
</ul>
</body>
</html>
`;
}
