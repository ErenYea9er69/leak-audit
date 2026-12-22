import { RedactionError } from "../errors.js";
import type { Redactor } from "../redact.js";
import { VERSION } from "../version.js";
import { scanTextForSecrets } from "./scan.js";
import type {
  ExposureWindow,
  GitHistoryEntry,
  RotationUrgency,
  SecretPatternHit,
  SecretsReport,
  TextInputFile,
} from "./types.js";

export interface SecretsOptions {
  redactor: Redactor;
  bundleFiles?: readonly TextInputFile[];
  repoFiles?: readonly TextInputFile[];
  /** Chronological git history entries (oldest -> newest or newest -> oldest; sorted by date). */
  historyEntries?: readonly GitHistoryEntry[];
  now?: () => number;
}

function sanitizeSecretsReport(report: SecretsReport, redactor: Redactor, rawSecrets: readonly string[]): SecretsReport {
  const walk = (v: unknown, depth: number): unknown => {
    if (depth > 20) throw new RedactionError("secrets report nests too deeply");
    if (typeof v === "string") return redactor.text(v);
    if (Array.isArray(v)) return v.map((x) => walk(x, depth + 1));
    if (typeof v === "object" && v !== null) {
      return Object.fromEntries(Object.entries(v as Record<string, unknown>).map(([k, x]) => [k, walk(x, depth + 1)]));
    }
    return v;
  };
  const clean = walk(report, 0) as SecretsReport;
  const text = JSON.stringify(clean);
  for (const raw of rawSecrets) {
    if (raw.length >= 8 && text.includes(raw)) {
      throw new RedactionError("a raw secret value reached the secrets report; nothing was written");
    }
  }
  if (JSON.stringify(walk(clean, 0)) !== text) {
    throw new RedactionError("secrets report is not stable under redaction; nothing was written");
  }
  return clean;
}

function urgencyFor(stillPresent: boolean, severity: ExposureWindow["severity"]): RotationUrgency {
  if (severity === "info" || severity === "low") return "none";
  if (stillPresent && severity === "critical") return "immediate";
  if (stillPresent || severity === "critical") return "high";
  return "medium";
}

export function runSecrets(opts: SecretsOptions): SecretsReport {
  const now = opts.now ?? Date.now;
  const startedAt = now();
  const bundleFiles = opts.bundleFiles ?? [];
  const repoFiles = opts.repoFiles ?? [];
  const historyEntries = opts.historyEntries ?? [];
  const notTested: string[] = [];

  const allHits: SecretPatternHit[] = [];
  const rawSecrets: string[] = [];
  const suppressedByKind: Record<string, number> = {};
  const exposuresMap = new Map<string, ExposureWindow>();
  let publishableSuppressed = 0;
  let identifiersSuppressed = 0;

  const noteHit = (hit: SecretPatternHit): void => {
    if (hit.classification === "publishable") {
      publishableSuppressed++;
      suppressedByKind[hit.kind] = (suppressedByKind[hit.kind] ?? 0) + 1;
      return;
    }
    if (hit.classification === "identifier") {
      identifiersSuppressed++;
      suppressedByKind[hit.kind] = (suppressedByKind[hit.kind] ?? 0) + 1;
      return;
    }
    allHits.push(hit);
    let win = exposuresMap.get(hit.fingerprint);
    if (win === undefined) {
      win = {
        fingerprint: hit.fingerprint,
        provider: hit.provider,
        kind: hit.kind,
        severity: hit.severity,
        stillPresent: false,
        rotationUrgency: "none",
        occurrences: 0,
        locations: [],
      };
      exposuresMap.set(hit.fingerprint, win);
    }
    win.occurrences++;
    const loc = `${hit.where}:${hit.line}`;
    if (!win.locations.includes(loc) && win.locations.length < 20) win.locations.push(loc);
    if (hit.source === "bundle" || hit.source === "repo") win.stillPresent = true;
  };

  for (const f of bundleFiles) {
    const r = scanTextForSecrets(f.name, f.content, "bundle", startedAt);
    rawSecrets.push(...r.rawValues);
    for (const h of r.hits) noteHit(h);
  }
  for (const f of repoFiles) {
    const r = scanTextForSecrets(f.name, f.content, "repo", startedAt);
    rawSecrets.push(...r.rawValues);
    for (const h of r.hits) noteHit(h);
  }

  // Git history exposure window (oldest -> newest)
  const lastAction = new Map<string, "add" | "remove">();
  const ordered = [...historyEntries].sort((a, b) => a.date.localeCompare(b.date));
  for (const entry of ordered) {
    const addedLines: string[] = [];
    const removedLines: string[] = [];
    for (const line of entry.patch.split(/\r?\n/)) {
      if (line.startsWith("+") && !line.startsWith("+++")) addedLines.push(line.slice(1));
      else if (line.startsWith("-") && !line.startsWith("---")) removedLines.push(line.slice(1));
    }
    const added = scanTextForSecrets(`commit:${entry.commit}`, addedLines.join("\n"), "git_history", startedAt);
    rawSecrets.push(...added.rawValues);
    for (const h of added.hits) {
      noteHit(h);
      const win = exposuresMap.get(h.fingerprint);
      if (win !== undefined) {
        if (win.firstSeenCommit === undefined) {
          win.firstSeenCommit = entry.commit;
          win.firstSeenDate = entry.date;
        }
        lastAction.set(h.fingerprint, "add");
      }
    }
    const removed = scanTextForSecrets(`commit:${entry.commit}`, removedLines.join("\n"), "git_history", startedAt);
    rawSecrets.push(...removed.rawValues);
    for (const h of removed.hits) {
      if (h.classification !== "secret") continue;
      const win = exposuresMap.get(h.fingerprint);
      if (win !== undefined) {
        win.removedInCommit = entry.commit;
        win.removedDate = entry.date;
        lastAction.set(h.fingerprint, "remove");
      }
    }
  }

  for (const [fp, action] of lastAction) {
    const win = exposuresMap.get(fp);
    if (win !== undefined && action === "add") win.stillPresent = true;
  }

  const exposures = [...exposuresMap.values()].map((e) => ({
    ...e,
    rotationUrgency: urgencyFor(e.stillPresent, e.severity),
  }));

  if (bundleFiles.length === 0) notTested.push("No public JS bundle files were supplied to the Phase 9 bundle secret scan.");
  if (repoFiles.length === 0) notTested.push("No repository working-tree files were supplied.");
  if (historyEntries.length === 0) notTested.push("No git history patch entries were supplied; exposure windows reflect current files only.");
  notTested.push("Live third-party secret validity checks (calling Stripe/OpenAI/AWS APIs) are never executed by this tool.");

  const report: SecretsReport = {
    schema: 1,
    tool: `stranger-test ${VERSION}`,
    startedAt: new Date(startedAt).toISOString(),
    finishedAt: new Date(now()).toISOString(),
    inputs: {
      bundleFiles: bundleFiles.length,
      repoFiles: repoFiles.length,
      historyCommits: historyEntries.length,
    },
    summary: {
      secretFindings: exposures.length,
      criticalSecrets: exposures.filter((e) => e.severity === "critical").length,
      highSecrets: exposures.filter((e) => e.severity === "high").length,
      publishableSuppressed,
      identifiersSuppressed,
      stillPresentSecrets: exposures.filter((e) => e.stillPresent).length,
    },
    exposures,
    hits: allHits,
    suppressedByKind,
    notTested,
  };

  return sanitizeSecretsReport(report, opts.redactor, rawSecrets);
}

export function summarizeSecrets(r: SecretsReport): string {
  const lines = [
    `secrets           ${r.summary.secretFindings} exposed secret(s) (critical:${r.summary.criticalSecrets}, high:${r.summary.highSecrets}, still_present:${r.summary.stillPresentSecrets}); suppressed ${r.summary.publishableSuppressed} publishable, ${r.summary.identifiersSuppressed} identifier(s)`,
  ];
  for (const e of r.exposures.slice(0, 15)) {
    const win = e.firstSeenCommit ? ` first:${e.firstSeenCommit.slice(0, 8)}` : "";
    const rem = e.removedInCommit ? ` removed:${e.removedInCommit.slice(0, 8)}` : "";
    lines.push(`  [${e.severity.toUpperCase()}] ${e.kind} fp:${e.fingerprint} urgency:${e.rotationUrgency} present:${e.stillPresent}${win}${rem}`);
  }
  for (const item of r.notTested) lines.push(`  not tested        ${item}`);
  return lines.join("\n");
}
