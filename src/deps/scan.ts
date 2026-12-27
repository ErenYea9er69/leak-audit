import { VERSION } from "../version.js";
import type { AdvisoryRecord, DepsFinding, DepsReport, ParsedDependency } from "./types.js";

const SUSPICIOUS_SCRIPT_RE = /\b(?:curl|wget|powershell|pwsh|iex|eval|base64|node\s+-e|python\s+-c|bash\s+-c|sh\s+-c)\b|https?:\/\//i;
const LIFECYCLE_SCRIPTS = new Set(["preinstall", "install", "postinstall", "prepublish", "preprepare", "prepare"]);
const SHA40_RE = /^[0-9a-f]{40}$/i;

function compareSemver(a: string, b: string): number | null {
  const parse = (v: string): [number, number, number] | null => {
    const m = /^v?(\d+)\.(\d+)\.(\d+)/.exec(v.trim());
    if (!m) return null;
    return [Number(m[1]), Number(m[2]), Number(m[3])];
  };
  const pa = parse(a);
  const pb = parse(b);
  if (!pa || !pb) return null;
  for (let i = 0; i < 3; i++) {
    if (pa[i]! !== pb[i]!) return pa[i]! < pb[i]! ? -1 : 1;
  }
  return 0;
}

export function parsePackageLock(jsonText: string): ParsedDependency[] {
  let parsed: unknown;
  try {
    parsed = JSON.parse(jsonText);
  } catch {
    return [];
  }
  if (typeof parsed !== "object" || parsed === null) return [];
  const doc = parsed as Record<string, unknown>;
  const deps: ParsedDependency[] = [];
  const seen = new Set<string>();

  if (typeof doc["packages"] === "object" && doc["packages"] !== null) {
    for (const [pkgPath, raw] of Object.entries(doc["packages"] as Record<string, unknown>)) {
      if (pkgPath === "" || typeof raw !== "object" || raw === null) continue;
      const entry = raw as Record<string, unknown>;
      const version = typeof entry["version"] === "string" ? entry["version"] : undefined;
      if (!version) continue;
      const idx = pkgPath.lastIndexOf("node_modules/");
      const name = idx >= 0 ? pkgPath.slice(idx + "node_modules/".length) : pkgPath;
      const key = `${name}@${version}`;
      if (seen.has(key)) continue;
      seen.add(key);
      deps.push({
        name,
        version,
        dev: entry["dev"] === true,
        ...(entry["hasInstallScript"] === true ? { hasInstallScript: true } : {}),
      });
    }
  } else if (typeof doc["dependencies"] === "object" && doc["dependencies"] !== null) {
    for (const [name, raw] of Object.entries(doc["dependencies"] as Record<string, unknown>)) {
      if (typeof raw !== "object" || raw === null) continue;
      const entry = raw as Record<string, unknown>;
      const version = typeof entry["version"] === "string" ? entry["version"] : undefined;
      if (!version) continue;
      const key = `${name}@${version}`;
      if (seen.has(key)) continue;
      seen.add(key);
      deps.push({ name, version, dev: entry["dev"] === true });
    }
  }

  return deps;
}

export function scanPackageJsonScripts(filePath: string, jsonText: string): DepsFinding[] {
  let parsed: unknown;
  try {
    parsed = JSON.parse(jsonText);
  } catch {
    return [];
  }
  if (typeof parsed !== "object" || parsed === null) return [];
  const scripts = (parsed as Record<string, unknown>)["scripts"];
  if (typeof scripts !== "object" || scripts === null) return [];
  const findings: DepsFinding[] = [];
  let seq = 0;

  for (const [name, rawCmd] of Object.entries(scripts as Record<string, unknown>)) {
    if (!LIFECYCLE_SCRIPTS.has(name) || typeof rawCmd !== "string") continue;
    const suspicious = SUSPICIOUS_SCRIPT_RE.test(rawCmd);
    findings.push({
      id: `deps.script.${++seq}`,
      code: suspicious ? "suspicious_install_script" : "lifecycle_script_present",
      severity: suspicious ? "high" : "info",
      grade: "TRACED",
      cwe: suspicious ? "CWE-506" : "CWE-829",
      object: `${filePath}#scripts.${name}`,
      title: suspicious
        ? `Suspicious lifecycle script "${name}" invokes network/eval/shell tools`
        : `Lifecycle script "${name}" is defined`,
      detail: suspicious
        ? `The "${name}" script matches supply-chain execution patterns (network download, eval, or inline shell).`
        : `Lifecycle scripts run automatically during package install/prepare steps.`,
      remediation: "Audit the script before installing, avoid running untrusted install scripts in CI, and use --ignore-scripts where possible.",
    });
  }

  return findings;
}

export function matchAdvisories(
  deps: readonly ParsedDependency[],
  advisories: readonly AdvisoryRecord[],
): DepsFinding[] {
  const findings: DepsFinding[] = [];
  let seq = 0;
  for (const dep of deps) {
    for (const adv of advisories) {
      if (adv.ecosystem !== "npm" || adv.package !== dep.name) continue;
      let hit = false;
      if (adv.exactVersions?.includes(dep.version)) hit = true;
      else if (adv.vulnerableBelow !== undefined) {
        const cmp = compareSemver(dep.version, adv.vulnerableBelow);
        if (cmp !== null && cmp < 0) hit = true;
      }
      if (!hit) continue;
      findings.push({
        id: `deps.adv.${++seq}`,
        code: "known_vulnerable_package",
        severity: adv.severity,
        grade: "TRACED",
        cwe: "CWE-1395",
        object: `${dep.name}@${dep.version}`,
        title: `${adv.id}: ${dep.name}@${dep.version}${adv.kev ? " (CISA KEV)" : ""}`,
        detail: `${adv.summary}${adv.fixedIn ? ` Fixed in ${adv.fixedIn}.` : ""}`,
        remediation: adv.fixedIn ? `Upgrade ${dep.name} to ${adv.fixedIn} or newer and re-run lockfile verification.` : `Review ${adv.id} and upgrade or mitigate ${dep.name}.`,
        ...(adv.kev === true ? { kev: true } : {}),
      });
    }
  }
  return findings;
}

export function scanGitHubWorkflow(filePath: string, yamlText: string): DepsFinding[] {
  const findings: DepsFinding[] = [];
  const lines = yamlText.split(/\r?\n/);
  let seq = 0;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;
    const trimmed = line.trim();
    if (trimmed.startsWith("#")) continue;

    const usesMatch = /^(?:-\s+)?uses:\s*["']?([^"'\s#]+)["']?/.exec(trimmed);
    if (usesMatch !== null) {
      const ref = usesMatch[1]!;
      // Local actions (./...) and docker:// images are handled separately.
      if (!ref.startsWith("./") && !ref.startsWith("docker://")) {
        const at = ref.lastIndexOf("@");
        const versionRef = at >= 0 ? ref.slice(at + 1) : "";
        if (!SHA40_RE.test(versionRef)) {
          findings.push({
            id: `deps.gha.pin.${++seq}`,
            code: "unpinned_github_action",
            severity: "medium",
            grade: "TRACED",
            cwe: "CWE-829",
            object: `${filePath}:${i + 1}`,
            title: `GitHub Action not pinned to a full commit SHA (${ref})`,
            detail: `Mutable tags or branch refs can be moved to malicious code without changing the workflow file.`,
            remediation: "Pin every third-party GitHub Action to its verified 40-character commit SHA.",
          });
        }
      }
    }

    if (/^permissions:\s*write-all\b/i.test(trimmed)) {
      findings.push({
        id: `deps.gha.perm.${++seq}`,
        code: "broad_workflow_permissions",
        severity: "high",
        grade: "TRACED",
        cwe: "CWE-250",
        object: `${filePath}:${i + 1}`,
        title: "GitHub Actions workflow grants write-all permissions",
        detail: "Over-broad GITHUB_TOKEN permissions amplify the blast radius of a compromised dependency or action.",
        remediation: "Set top-level permissions to `contents: read` and grant minimal write scopes per job.",
      });
    }
  }

  return findings;
}

export function scanNextMiddlewareAuth(filePath: string, source: string): DepsFinding[] {
  const isMiddleware = /(?:^|[/\\])(?:middleware|proxy)\.(?:ts|js|mjs|cjs)$/i.test(filePath);
  if (!isMiddleware) return [];
  const hasAuthCheck = /\b(?:getSession|getUser|verifyJwt|auth\(|redirect\(|NextResponse\.redirect|401|403)\b/i.test(source);
  if (!hasAuthCheck) return [];
  return [{
    id: "deps.next.middleware-auth",
    code: "nextjs_middleware_only_auth",
    severity: "medium",
    grade: "LEAD",
    cwe: "CWE-862",
    object: filePath,
    title: "Auth logic detected inside Next.js middleware/proxy file",
    detail: "Middleware-only auth checks have historically been bypassed in Next.js. Ensure every Server Action, route handler, and data-layer query independently enforces authentication and authorization.",
    remediation: "Verify session/tenant authorization inside every server handler, RSC data loader, and database RLS policy rather than relying only on middleware.",
  }];
}

export interface RunDepsOptions {
  packageJsons?: readonly { name: string; content: string }[];
  lockfiles?: readonly { name: string; content: string }[];
  workflows?: readonly { name: string; content: string }[];
  sourceFiles?: readonly { name: string; content: string }[];
  advisories?: readonly AdvisoryRecord[];
  now?: () => number;
}

export function runDeps(opts: RunDepsOptions): DepsReport {
  const now = opts.now ?? Date.now;
  const dependencies: ParsedDependency[] = [];
  const findings: DepsFinding[] = [];
  const notTested: string[] = [];

  for (const lf of opts.lockfiles ?? []) {
    dependencies.push(...parsePackageLock(lf.content));
  }
  for (const pj of opts.packageJsons ?? []) {
    findings.push(...scanPackageJsonScripts(pj.name, pj.content));
  }
  for (const wf of opts.workflows ?? []) {
    findings.push(...scanGitHubWorkflow(wf.name, wf.content));
  }
  for (const sf of opts.sourceFiles ?? []) {
    findings.push(...scanNextMiddlewareAuth(sf.name, sf.content));
  }

  const advisories = opts.advisories ?? [];
  if (dependencies.length > 0 && advisories.length > 0) {
    findings.push(...matchAdvisories(dependencies, advisories));
  } else if (dependencies.length > 0 && advisories.length === 0) {
    notTested.push("Lockfile dependencies were parsed, but no offline OSV/KEV advisory snapshot was supplied for version matching.");
  }
  if ((opts.lockfiles?.length ?? 0) === 0) {
    notTested.push("No package-lock.json was supplied; dependency version matching was not run.");
  }
  if ((opts.workflows?.length ?? 0) === 0) {
    notTested.push("No GitHub Actions workflow files were supplied.");
  }

  const count = (sev: DepsFinding["severity"]) => findings.filter((f) => f.severity === sev).length;

  return {
    schema: 1,
    tool: `stranger-test ${VERSION}`,
    generatedAt: new Date(now()).toISOString(),
    summary: {
      dependenciesScanned: dependencies.length,
      advisoriesChecked: advisories.length,
      findings: findings.length,
      critical: count("critical"),
      high: count("high"),
      medium: count("medium"),
      low: count("low"),
    },
    dependencies,
    findings,
    notTested,
  };
}

export function summarizeDeps(r: DepsReport): string {
  const lines = [
    `deps              ${r.summary.dependenciesScanned} package(s), ${r.summary.findings} finding(s) (critical:${r.summary.critical}, high:${r.summary.high}, medium:${r.summary.medium}, low:${r.summary.low})`,
  ];
  for (const f of r.findings.slice(0, 15)) {
    lines.push(`  [${f.severity.toUpperCase()}] ${f.title} (${f.object})`);
  }
  for (const n of r.notTested) lines.push(`  not tested        ${n}`);
  return lines.join("\n");
}
