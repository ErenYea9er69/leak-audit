import type { SqlFileInput } from "../internals/types.js";
import type { StorageBucketPolicy, StoragePolicyFinding } from "./types.js";

// Offline review of Supabase Storage SQL policies (storage.buckets and storage.objects).
// Detects public buckets, broad SELECT policies lacking auth.uid(), missing folder-ownership
// rules (`storage.foldername(name)`), missing bucket_id filters, TO public, and missing WITH CHECK.

function stripCommentsPreserveLines(sql: string): string {
  let out = "";
  let i = 0;
  const n = sql.length;
  while (i < n) {
    if (sql[i] === "-" && sql[i + 1] === "-") {
      while (i < n && sql[i] !== "\n") { out += " "; i++; }
      continue;
    }
    if (sql[i] === "/" && sql[i + 1] === "*") {
      out += "  ";
      i += 2;
      while (i < n && !(sql[i] === "*" && sql[i + 1] === "/")) {
        out += sql[i] === "\n" ? "\n" : " ";
        i++;
      }
      if (i < n) { out += "  "; i += 2; }
      continue;
    }
  if (sql[i] === "'") {
      out += sql[i]!;
      i++;
      while (i < n) {
        out += sql[i]!;
        if (sql[i] === "'") {
          if (sql[i + 1] === "'") { out += sql[i + 1]!; i += 2; continue; }
          i++;
          break;
        }
        i++;
      }
      continue;
    }
    out += sql[i]!;
    i++;
  }
  return out;
}

function lineOf(text: string, offset: number): number {
  let line = 1;
  for (let i = 0; i < offset && i < text.length; i++) if (text[i] === "\n") line++;
  return line;
}

function splitStatements(sql: string): { text: string; startOffset: number }[] {
  const out: { text: string; startOffset: number }[] = [];
  let start = 0;
  let inSingle = false;
  for (let i = 0; i < sql.length; i++) {
    const c = sql[i]!;
    if (inSingle) {
      if (c === "'") {
        if (sql[i + 1] === "'") i++;
        else inSingle = false;
      }
      continue;
    }
    if (c === "'") { inSingle = true; continue; }
    if (c === ";") {
      const t = sql.slice(start, i).trim();
      if (t !== "") out.push({ text: t, startOffset: start });
      start = i + 1;
    }
  }
  const tail = sql.slice(start).trim();
  if (tail !== "") out.push({ text: tail, startOffset: start });
  return out;
}

function extractParen(stmt: string, re: RegExp): string | null {
  const m = re.exec(stmt);
  if (m === null) return null;
  let i = m.index + m[0].length;
  while (i < stmt.length && /\s/.test(stmt[i]!)) i++;
  if (stmt[i] !== "(") return null;
  let depth = 0;
  const start = i + 1;
  while (i < stmt.length) {
    if (sqlChar(stmt[i]!) === "(") depth++;
    else if (sqlChar(stmt[i]!) === ")") {
      depth--;
      if (depth === 0) return stmt.slice(start, i).trim();
    }
    i++;
  }
  return stmt.slice(start).trim();
}

const sqlChar = (c: string): string => c;

const hasFolderOwnership = (expr: string): boolean =>
  /storage\.foldername\s*\(\s*name\s*\)/i.test(expr) && /auth\.uid\s*\(\s*\)/i.test(expr);

const hasAuthCheck = (expr: string): boolean =>
  /auth\.uid\s*\(\s*\)|auth\.role\s*\(\s*\)/i.test(expr);

export function reviewStoragePolicies(files: readonly SqlFileInput[]): {
  buckets: StorageBucketPolicy[];
  findings: StoragePolicyFinding[];
} {
  const buckets = new Map<string, StorageBucketPolicy>();
  const findings: StoragePolicyFinding[] = [];
  let seq = 0;

  const add = (f: Omit<StoragePolicyFinding, "id">): void => {
    findings.push({ id: `stg.${++seq}.${f.code}`, ...f });
  };

  for (const file of files) {
    const cleaned = stripCommentsPreserveLines(file.content);
    for (const { text, startOffset } of splitStatements(cleaned)) {
      const line = lineOf(cleaned, startOffset);

      // INSERT INTO storage.buckets (id, name, public) VALUES ('screenshots', 'screenshots', true)
      if (/^INSERT\s+INTO\s+storage\.buckets\b/i.test(text)) {
        const colMatch = /INSERT\s+INTO\s+storage\.buckets\s*\(([^)]+)\)\s*VALUES\s*([\s\S]+)$/i.exec(text);
        if (colMatch !== null) {
          const cols = colMatch[1]!.split(",").map((c) => c.trim().replace(/^"|"$/g, "").toLowerCase());
          const idIdx = Math.max(0, cols.indexOf("id"));
          const pubIdx = cols.indexOf("public");
          const tuples = [...colMatch[2]!.matchAll(/\(([^)]+)\)/g)];
          for (const tm of tuples) {
            const vals = tm[1]!.split(",").map((v) => v.trim());
            const name = vals[idIdx]?.replace(/^'|'$/g, "");
            if (!name) continue;
            const isPublic = pubIdx !== -1 ? /^true$/i.test(vals[pubIdx] ?? "") : false;
            buckets.set(name, { bucket: name, isPublic, file: file.name, line });
            if (isPublic) {
              add({
                severity: "medium",
                code: "storage_public_bucket",
                bucket: name,
                title: `Storage bucket "${name}" is marked public`,
                detail: `Bucket "${name}" allows unauthenticated access to objects via /storage/v1/object/public/${name}/...`,
                file: file.name,
                line,
                remediation: "Set public = false unless every file in this bucket is intentionally world-readable.",
              });
            }
          }
        }
        continue;
      }

      // CREATE POLICY ... ON storage.objects ...
      const polMatch = /^CREATE\s+POLICY\s+(?:"([^"]+)"|([A-Za-z_][A-Za-z0-9_$]*))\s+ON\s+storage\.objects\b/i.exec(text);
      if (polMatch !== null) {
        const policyName = polMatch[1] ?? polMatch[2]!;
        const forMatch = /\bFOR\s+(SELECT|INSERT|UPDATE|DELETE|ALL)\b/i.exec(text);
        const command = (forMatch?.[1]?.toUpperCase() ?? "ALL") as "SELECT" | "INSERT" | "UPDATE" | "DELETE" | "ALL";
        const toMatch = /\bTO\s+([A-Za-z0-9_.,\s"]+)(?=\s+(?:USING|WITH\s+CHECK)\b|$)/i.exec(text);
        const roles = toMatch !== null ? toMatch[1]!.split(",").map((r) => r.trim().replace(/^"|"$/g, "").toLowerCase()) : ["public"];
        const usingExpr = extractParen(text, /\bUSING\b/i);
        const withCheckExpr = extractParen(text, /\bWITH\s+CHECK\b/i);
        const combined = `${usingExpr ?? ""} ${withCheckExpr ?? ""}`.trim();
        const bucketMatch = /bucket_id\s*=\s*'([A-Za-z0-9._-]+)'/i.exec(combined);
        const bucket = bucketMatch?.[1] ?? "(all buckets)";

        if (bucketMatch === null) {
          add({
            severity: "high",
            code: "storage_unscoped_bucket",
            bucket,
            title: `storage.objects policy "${policyName}" does not filter by bucket_id`,
            detail: `Policy applies across all storage buckets for ${command} (${roles.join(", ")}).`,
            file: file.name,
            line,
            remediation: "Add bucket_id = '<bucket>' to restrict the policy to one bucket.",
          });
        }
        if (roles.includes("public")) {
          add({
            severity: command === "SELECT" ? "medium" : "high",
            code: "storage_to_public",
            bucket,
            title: `storage.objects policy "${policyName}" applies TO public`,
            detail: toMatch !== null ? "Policy explicitly targets TO public." : "Policy omits TO <role>, defaulting to TO public (includes anon).",
            file: file.name,
            line,
            remediation: "Add TO authenticated unless anonymous storage access is intended.",
          });
        }
        if ((command === "INSERT" || command === "UPDATE" || command === "ALL") && withCheckExpr === null) {
          add({
            severity: "high",
            code: "storage_missing_with_check",
            bucket,
            title: `storage.objects ${command} policy "${policyName}" lacks WITH CHECK`,
            detail: `Policy for ${command} has no WITH CHECK clause to enforce upload/update path ownership.`,
            file: file.name,
            line,
            remediation: "Add WITH CHECK (bucket_id = '...' AND (storage.foldername(name))[1] = auth.uid()::text).",
          });
        }
        if (command === "SELECT" && usingExpr !== null && !hasAuthCheck(usingExpr)) {
          add({
            severity: "high",
            code: "storage_broad_select",
            bucket,
            title: `storage.objects SELECT policy "${policyName}" allows read without auth.uid() check`,
            detail: `USING (${usingExpr}) grants read/listing access without checking caller identity or folder ownership.`,
            file: file.name,
            line,
            remediation: "Restrict SELECT to owner folders using (storage.foldername(name))[1] = auth.uid()::text unless public.",
          });
        }
        if (combined !== "" && hasAuthCheck(combined) && !hasFolderOwnership(combined)) {
          add({
            severity: "medium",
            code: "storage_missing_folder_ownership",
            bucket,
            title: `storage.objects policy "${policyName}" lacks folder-ownership rule`,
            detail: `Policy checks auth but does not bind paths to (storage.foldername(name))[1] = auth.uid()::text.`,
            file: file.name,
            line,
            remediation: "Enforce per-user folder isolation with (storage.foldername(name))[1] = auth.uid()::text.",
          });
        }
      }
    }
  }

  return { buckets: [...buckets.values()], findings };
}
