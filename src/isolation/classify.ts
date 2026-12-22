import { errorFields, type Answer } from "../anon/classify.js";
import type { ProbeKind, ProbeOutcome, ProbeVerdict } from "./types.js";

// Pure verdict classifiers for Phase 5 differential isolation probes. No I/O, no clock.
//
// Core invariant (same honesty standard as Phase 4):
//   - On PostgREST, a bare 401/403 or JWT error (PGRST301/302/303) means the token was rejected BEFORE access
//     control ran -> INCONCLUSIVE (`key_rejected`), never `BLOCKED`.
//   - PostgreSQL 42501 (insufficient_privilege) proves the role was accepted and refused -> BLOCKED.
//   - On non-PostgREST app endpoints, 401/403 from a validated role session IS the access-control check working -> BLOCKED.
//   - For horizontal/tenant probes, if the owner baseline did NOT return rows, we NEVER claim BLOCKED.

const KNOWN_CODE = /^(?:PGRST\d{3}|[0-9A-Z]{5})$/;

function parseJson(text: string): { ok: true; value: unknown } | { ok: false } {
  try {
    return { ok: true, value: JSON.parse(text) };
  } catch {
    return { ok: false };
  }
}

function serverCode(json: unknown): string | undefined {
  const e = errorFields(json);
  return e?.code !== undefined && KNOWN_CODE.test(e.code) ? e.code : undefined;
}

const isHtml = (a: Answer): boolean => /html/i.test(a.headers["content-type"] ?? "") || /^\s*</.test(a.body.slice(0, 64));

/** Extracts stringified record identifiers from `idColumn` across returned rows (held in memory only). */
export function extractRecordIds(data: unknown, idColumn: string | undefined): Set<string> {
  const out = new Set<string>();
  if (idColumn === undefined) return out;
  const rows = Array.isArray(data) ? data : data !== null && typeof data === "object" ? [data] : [];
  for (const r of rows) {
    if (r !== null && typeof r === "object" && idColumn in r) {
      const v = (r as Record<string, unknown>)[idColumn];
      if (v !== undefined && v !== null) out.add(String(v));
    }
  }
  return out;
}

export function classifyRoleControl(a: Answer, mode: "postgrest" | "http"): "accepted" | "rejected" | "unknown" {
  const parsed = parseJson(a.body);
  const code = parsed.ok ? serverCode(parsed.value) : undefined;
  if (code === "PGRST301" || code === "PGRST302" || code === "PGRST303") return "rejected";
  if (mode === "postgrest") {
    if (a.status === 404 && (code === "PGRST205" || code === "42P01")) return "accepted";
    if (a.status === 401 || a.status === 403) return "rejected";
    return "unknown";
  }
  if (a.status >= 200 && a.status < 300) return "accepted";
  if (a.status === 401 || a.status === 403) return "rejected";
  return "unknown";
}

export interface DifferentialInput {
  kind: ProbeKind;
  isPostgrest: boolean;
  /** Whether the owner/admin baseline verified that the target record/route exists and returns data. */
  baselineOk?: boolean;
  /** Owner's canary record IDs (in memory only) for horizontal/tenant overlap checks. */
  ownerIds?: ReadonlySet<string>;
  idColumn?: string;
}

export interface ClassifiedProbe {
  verdict: ProbeVerdict;
  outcome: ProbeOutcome;
  code?: string;
  returned: number | null;
  matchedOwnerRecord?: boolean;
  data?: unknown;
  caveat?: string;
}

export function classifyIsolationProbe(a: Answer, opts: DifferentialInput): ClassifiedProbe {
  const parsed = parseJson(a.body);
  const json = parsed.ok ? parsed.value : undefined;
  const code = parsed.ok ? serverCode(json) : undefined;
  const withCode = code !== undefined ? { code } : {};

  if (a.status === 200 || a.status === 206) {
    if (!parsed.ok) {
      return {
        verdict: "INCONCLUSIVE",
        outcome: isHtml(a) ? "html_fallback" : "not_json",
        returned: null,
        caveat: isHtml(a) ? "HTML response (likely SPA catch-all), not API data." : "2xx response was not JSON.",
      };
    }
    const items = Array.isArray(json) ? json : json === null || json === "" || (typeof json === "object" && Object.keys(json as object).length === 0) ? [] : [json];
    if (items.length === 0) {
      return {
        verdict: "BLOCKED",
        outcome: "empty",
        returned: 0,
        caveat: opts.baselineOk === true ? "Owner read succeeded while this role received no rows (RLS or filter blocked access)." : "Empty response; verify owner baseline exists before relying on this as protection.",
      };
    }
    if (opts.kind === "horizontal_idor" || opts.kind === "tenant_boundary") {
      let matchedOwnerRecord: boolean | undefined;
      if (opts.ownerIds !== undefined && opts.ownerIds.size > 0 && opts.idColumn !== undefined) {
        const gotIds = extractRecordIds(json, opts.idColumn);
        matchedOwnerRecord = [...gotIds].some((id) => opts.ownerIds!.has(id));
        if (!matchedOwnerRecord && gotIds.size > 0) {
          return {
            verdict: "BLOCKED",
            outcome: "empty",
            returned: items.length,
            matchedOwnerRecord: false,
            data: json,
            caveat: "Response returned rows, but none matched the owner's canary ID.",
          };
        }
      }
      return {
        verdict: "LEAKED",
        outcome: "cross_account_rows",
        returned: items.length,
        ...(matchedOwnerRecord !== undefined ? { matchedOwnerRecord } : {}),
        data: json,
      };
    }
    return {
      verdict: "LEAKED",
      outcome: opts.kind === "vertical_privilege" ? "admin_data_returned" : "bypass_rows",
      returned: items.length,
      data: json,
    };
  }

  if (a.status === 204) {
    return {
      verdict: "BLOCKED",
      outcome: "empty",
      returned: 0,
      caveat: "HTTP 204 returned no content.",
    };
  }

  if (code === "42501") return { verdict: "BLOCKED", outcome: "permission_denied", ...withCode, returned: null };
  if (code === "PGRST301" || code === "PGRST302" || code === "PGRST303") {
    return { verdict: "INCONCLUSIVE", outcome: "key_rejected", ...withCode, returned: null, caveat: "Token was rejected before authorization ran." };
  }
  if (code === "PGRST205" || code === "42P01") return { verdict: "INCONCLUSIVE", outcome: "not_found", ...withCode, returned: null, caveat: "Table/view not found in schema cache." };
  if (code === "PGRST202" || code === "42883") {
    const err = errorFields(json);
    if (/Perhaps you meant/i.test(err?.hint ?? "")) {
      return { verdict: "INCONCLUSIVE", outcome: "needs_arguments", ...withCode, returned: null, caveat: "RPC exists but requires arguments." };
    }
    return { verdict: "INCONCLUSIVE", outcome: "not_found", ...withCode, returned: null };
  }
  if (code === "25006") {
    return { verdict: "INCONCLUSIVE", outcome: "read_only_refused", ...withCode, returned: null, caveat: "Function attempted to write inside a read-only GET transaction." };
  }

  if (a.status === 401 || a.status === 403) {
    if (opts.isPostgrest) {
      return {
        verdict: "INCONCLUSIVE",
        outcome: "key_rejected",
        ...withCode,
        returned: null,
        caveat: "PostgREST/gateway returned 401/403 without SQLSTATE 42501; credential or gateway rejected the request before PostgreSQL checked RLS.",
      };
    }
    return { verdict: "BLOCKED", outcome: "unauthorized", ...withCode, returned: null };
  }
  if (a.status === 404) {
    // An app hiding a foreign object behind 404 when the owner baseline returned 200 IS valid IDOR protection.
    if ((opts.kind === "horizontal_idor" || opts.kind === "tenant_boundary") && opts.baselineOk === true) {
      return { verdict: "BLOCKED", outcome: "not_found", returned: null, caveat: "Owner received 200 while this role received 404." };
    }
    return { verdict: "INCONCLUSIVE", outcome: "not_found", returned: null };
  }
  if (a.status === 405) return { verdict: "BLOCKED", outcome: "method_not_allowed", returned: null };
  if (a.status >= 300 && a.status < 400) {
    const loc = a.headers["location"] ?? "";
    if (/login|signin|sign-in|auth/i.test(loc)) return { verdict: "BLOCKED", outcome: "unauthorized", returned: null, caveat: "Redirected to sign-in." };
    return { verdict: "INCONCLUSIVE", outcome: "redirect", returned: null };
  }
  if (a.status === 429) return { verdict: "INCONCLUSIVE", outcome: "rate_limited", returned: null };
  if (a.status >= 500) return { verdict: "INCONCLUSIVE", outcome: "server_error", returned: null };
  if (a.status >= 400) return { verdict: "INCONCLUSIVE", outcome: "bad_request", returned: null };
  return { verdict: "INCONCLUSIVE", outcome: "unexpected_status", returned: null };
}
