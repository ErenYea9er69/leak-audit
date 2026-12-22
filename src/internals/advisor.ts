import type { AdvisorLintInput, InternalsFinding, InternalsSeverity } from "./types.js";

// Parses Supabase Security Advisor JSON exports (array, { lints: [...] }, { result: [...] }, or { data: [...] }).
// Recognises Supabase's documented advisor codes:
//   0007 policy_exists_rls_disabled
//   0010 security_definer_view
//   0011 function_search_path_mutable
//   0013 rls_disabled_in_public
//   0014 extension_in_public
//   0016 materialized_view_in_api
//   0024 permissive_rls_policy

const KNOWN_LINTS: Readonly<Record<string, { code: string; severity: InternalsSeverity; title: string }>> = {
  policy_exists_rls_disabled: { code: "0007", severity: "high", title: "RLS policies exist but RLS is disabled" },
  security_definer_view: { code: "0010", severity: "high", title: "View defined with SECURITY DEFINER behavior" },
  function_search_path_mutable: { code: "0011", severity: "medium", title: "Function has mutable search_path" },
  rls_disabled_in_public: { code: "0013", severity: "high", title: "Table in exposed schema has RLS disabled" },
  extension_in_public: { code: "0014", severity: "low", title: "Extension installed in public schema" },
  materialized_view_in_api: { code: "0016", severity: "medium", title: "Materialized view exposed to API roles" },
  permissive_rls_policy: { code: "0024", severity: "high", title: "Overly permissive RLS policy" },
};

const CODE_TO_SEVERITY: Readonly<Record<string, InternalsSeverity>> = {
  "0007": "high",
  "0010": "high",
  "0011": "medium",
  "0013": "high",
  "0014": "low",
  "0016": "medium",
  "0024": "high",
};

function levelToSeverity(level: string | undefined): InternalsSeverity {
  const l = (level ?? "").toUpperCase();
  if (l === "CRITICAL") return "critical";
  if (l === "ERROR") return "high";
  if (l === "WARN" || l === "WARNING") return "medium";
  if (l === "INFO") return "info";
  return "low";
}

function extractLintArray(raw: unknown): AdvisorLintInput[] {
  if (Array.isArray(raw)) return raw.filter((x): x is AdvisorLintInput => typeof x === "object" && x !== null && !Array.isArray(x));
  if (typeof raw === "object" && raw !== null) {
    const obj = raw as Record<string, unknown>;
    for (const key of ["lints", "result", "data", "findings", "issues"]) {
      if (Array.isArray(obj[key])) {
        return (obj[key] as unknown[]).filter((x): x is AdvisorLintInput => typeof x === "object" && x !== null && !Array.isArray(x));
      }
    }
  }
  return [];
}

function objectFromMetadata(meta: Record<string, unknown> | undefined): string {
  if (meta === undefined) return "(advisor)";
  const schema = typeof meta["schema"] === "string" ? meta["schema"] : undefined;
  const name = typeof meta["name"] === "string" ? meta["name"] : typeof meta["table"] === "string" ? meta["table"] : undefined;
  if (schema !== undefined && name !== undefined) return `${schema}.${name}`;
  return name ?? schema ?? "(advisor)";
}

function codeFromLint(lint: AdvisorLintInput): string {
  if (typeof lint.code === "string" && lint.code.trim() !== "") return lint.code.trim();
  const known = lint.name !== undefined ? KNOWN_LINTS[lint.name] : undefined;
  if (known !== undefined) return known.code;
  const m = /\b(00\d{2})\b/.exec(`${lint.name ?? ""} ${lint.title ?? ""} ${lint.cache_key ?? ""}`);
  if (m !== null) return m[1]!;
  return lint.name ?? "advisor_lint";
}

export function parseAdvisorOutput(raw: unknown): { lintCount: number; findings: InternalsFinding[] } {
  const lints = extractLintArray(raw);
  const findings: InternalsFinding[] = [];
  lints.forEach((lint, idx) => {
    const known = lint.name !== undefined ? KNOWN_LINTS[lint.name] : undefined;
    const code = codeFromLint(lint);
    const severity = known?.severity ?? CODE_TO_SEVERITY[code] ?? levelToSeverity(lint.level);
    const title = lint.title?.trim() || known?.title || lint.name || `Supabase advisor lint ${code}`;
    const object = objectFromMetadata(lint.metadata);
    const detail = lint.detail?.trim() || lint.description?.trim() || title;
    const remediation = lint.remediation?.trim() || undefined;
    findings.push({
      id: `adv.${idx + 1}.${code}`,
      category: "advisor",
      severity,
      code,
      title,
      object,
      detail,
      ...(remediation !== undefined ? { remediation } : {}),
    });
  });
  return { lintCount: lints.length, findings };
}
