import type { InternalsFinding, SecretKeyPathEntry, SourceFileInput } from "./types.js";

// Scans server / Edge Function source files for paths using Supabase service_role or sb_secret_ keys
// without an explicit authorization check in the same file. Never stores raw secret values.

const SECRET_PATTERNS: readonly { re: RegExp; kind: SecretKeyPathEntry["kind"]; label: string }[] = [
  { re: /\bSUPABASE_SECRET_KEYS?\b/g, kind: "supabase_secret_env", label: "Supabase secret key environment variable reference" },
  { re: /\bSUPABASE_SERVICE_ROLE_KEY\b|\bSERVICE_ROLE_KEY\b/g, kind: "service_role_env", label: "legacy service_role environment variable reference" },
  { re: /sb_secret_[A-Za-z0-9_-]{8,}/g, kind: "sb_secret_literal", label: "hardcoded sb_secret_ key" },
  { re: /\bcreateClient\s*\([^)]{0,400}(?:service|admin|secret)/gi, kind: "admin_client", label: "admin/service createClient() call" },
];

const AUTHZ_SIGNALS: readonly { re: RegExp; label: string }[] = [
  { re: /\.auth\.getUser\s*\(/, label: "supabase.auth.getUser()" },
  { re: /\.auth\.getClaims\s*\(/, label: "supabase.auth.getClaims()" },
  { re: /\bverifyJwt\b|\bjwtVerify\b|\bgetServerSession\b|\brequireAuth\b|\brequireAdmin\b/, label: "explicit auth verifier" },
  { re: /\brole\s*===\s*["']admin["']|\bis_admin\b|\bhasRole\s*\(/, label: "role check" },
];

function lineOf(text: string, offset: number): number {
  let line = 1;
  for (let i = 0; i < offset && i < text.length; i++) if (text[i] === "\n") line++;
  return line;
}

export function auditSecretKeyPaths(files: readonly SourceFileInput[]): {
  entries: SecretKeyPathEntry[];
  findings: InternalsFinding[];
} {
  const entries: SecretKeyPathEntry[] = [];
  const findings: InternalsFinding[] = [];
  let seq = 0;

  for (const file of files) {
    const authzSignals: string[] = [];
    for (const s of AUTHZ_SIGNALS) {
      if (s.re.test(file.content)) authzSignals.push(s.label);
    }
    const hasAuthzCheck = authzSignals.length > 0;
    const seenLines = new Set<number>();

    for (const pat of SECRET_PATTERNS) {
      pat.re.lastIndex = 0;
      for (let m = pat.re.exec(file.content); m !== null; m = pat.re.exec(file.content)) {
        const line = lineOf(file.content, m.index);
        const lineStart = file.content.lastIndexOf("\n", m.index) + 1;
        const prefix = file.content.slice(lineStart, m.index).trimStart();
        if (prefix.startsWith("//") || prefix.startsWith("*")) continue;
        if (seenLines.has(line) && pat.kind !== "sb_secret_literal") continue;
        seenLines.add(line);

        entries.push({ file: file.name, line, kind: pat.kind, hasAuthzCheck, authzSignals });

        if (pat.kind === "sb_secret_literal") {
          findings.push({
            id: `sk.${++seq}.hardcoded_secret`,
            category: "secret_key_path",
            severity: "critical",
            code: "hardcoded_sb_secret",
            title: "Hardcoded sb_secret_ key in server code",
            object: file.name,
            detail: "A literal sb_secret_ key appears in source code (value redacted and never stored).",
            file: file.name,
            line,
            remediation: "Rotate the key immediately and load it from environment secrets instead.",
          });
        } else if (!hasAuthzCheck) {
          findings.push({
            id: `sk.${++seq}.unchecked_service_role`,
            category: "secret_key_path",
            severity: "high",
            code: "service_role_without_authz",
            title: "Privileged Supabase key path without explicit authorization check",
            object: file.name,
            detail: `Detected ${pat.label} without a recognized auth/role check in the same file. This source-level heuristic does not prove that the path is remotely reachable.`,
            file: file.name,
            line,
            remediation: "Verify the caller's session and authorization before executing service_role operations.",
          });
        }
      }
    }
  }

  return { entries, findings };
}
