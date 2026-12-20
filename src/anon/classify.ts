import type { Outcome, Verdict } from "./types.js";

// Reads one response and says what it means for the question "can a stranger read this?". Pure: no I/O, no clock.
//
// The one rule everything here serves: a refusal only counts as "protected" when it proves the server looked at the
// request and decided. A key the gateway rejects answers 401 for every table, so a scan with a bad key would report
// "nothing is readable" for an app that leaks everything. The only 4xx that counts as a denial is PostgreSQL's own
// insufficient_privilege (SQLSTATE 42501), because it can only come from a role that was accepted and then refused.
// Everything else that is not an answer is INCONCLUSIVE.
//
// Sources for the codes (PostgREST documentation, "Errors"): 42501 is HTTP 401 for the anonymous role and 403 for a
// signed-in one; PGRST205 table not in the schema cache; PGRST202 function not found; PGRST106 schema not exposed;
// PGRST301/302/303 JWT problems. Newer PostgREST uses PGRST205 where older versions answered 42P01.

export interface Classified {
  verdict: Verdict;
  outcome: Outcome;
  /** PostgREST or PostgreSQL error code, when the body carried one. */
  code?: string;
  /** Number of rows (items) in a 2xx answer. */
  returned: number | null;
  /**
   * The parsed body of a 2xx answer, for the sensitivity classifier and the row counter. Held in memory by the caller
   * and dropped; it is never copied into a report.
   */
  data?: unknown;
  caveat?: string;
  /** A table name the server suggested for a misspelt one (PGRST205 hint). */
  suggestion?: string;
}

export interface Answer {
  status: number;
  headers: Readonly<Record<string, string>>;
  body: string;
}

export interface ErrorFields {
  code?: string;
  message?: string;
  hint?: string;
}

const KNOWN_CODE = /^(?:PGRST\d{3}|[0-9A-Z]{5})$/;

/** `{code, message, hint}` from a JSON error body, or null when the body is not an error object. */
export function errorFields(json: unknown): ErrorFields | null {
  if (typeof json !== "object" || json === null || Array.isArray(json)) return null;
  const o = json as Record<string, unknown>;
  const code = typeof o["code"] === "string" ? o["code"] : undefined;
  const message = typeof o["message"] === "string" ? o["message"] : typeof o["msg"] === "string" ? o["msg"] : undefined;
  const hint = typeof o["hint"] === "string" ? o["hint"] : undefined;
  if (code === undefined && message === undefined) return null;
  return { ...(code !== undefined ? { code } : {}), ...(message !== undefined ? { message } : {}), ...(hint !== undefined ? { hint } : {}) };
}

function parseJson(text: string): { ok: true; value: unknown } | { ok: false } {
  try {
    return { ok: true, value: JSON.parse(text) };
  } catch {
    return { ok: false };
  }
}

const isHtml = (a: Answer): boolean => /html/i.test(a.headers["content-type"] ?? "") || /^\s*</.test(a.body.slice(0, 64));

/** Code only when it looks like one PostgREST or PostgreSQL produces. A gateway's own `code` field can be anything. */
function serverCode(e: ErrorFields | null): string | undefined {
  return e?.code !== undefined && KNOWN_CODE.test(e.code) ? e.code : undefined;
}

export const EMPTY_CAVEAT =
  "HTTP 200 with no data. An empty table and row level security hiding every row look the same to a stranger; database access (the Supabase internals section) settles which it is.";

function suggestionOf(hint: string | undefined): string | undefined {
  if (hint === undefined) return undefined;
  const m = /Perhaps you meant the (?:table|view) '([A-Za-z0-9_.]{1,130})'/.exec(hint);
  return m?.[1];
}

const result = (verdict: Verdict, outcome: Outcome, extra: Partial<Classified> = {}): Classified => ({ verdict, outcome, returned: null, ...extra });

/**
 * A read of a PostgREST table or view (`/rest/v1/<name>`) or of a function (`/rest/v1/rpc/<name>`).
 */
export function classifyRead(kind: "table" | "rpc", a: Answer): Classified {
  const parsed = parseJson(a.body);
  const json = parsed.ok ? parsed.value : undefined;
  const err = parsed.ok ? errorFields(json) : null;
  const code = serverCode(err);
  const withCode = code !== undefined ? { code } : {};

  if (a.status === 200 || a.status === 206) {
    if (!parsed.ok) return result("INCONCLUSIVE", isHtml(a) ? "html_fallback" : "not_json");
    if (Array.isArray(json)) {
      return json.length > 0
        ? result("READABLE", "rows", { returned: json.length, data: json })
        : result("NOT_READABLE", "empty", { returned: 0, caveat: EMPTY_CAVEAT });
    }
    if (kind === "table") return result("INCONCLUSIVE", "unexpected_shape", { caveat: "A table read answered with something other than a list of rows." });
    // A function can return a single object or a scalar.
    const empty = json === null || json === "" || (typeof json === "object" && Object.keys(json as object).length === 0);
    return empty
      ? result("NOT_READABLE", "empty", { returned: 0, caveat: "The function ran and returned nothing." })
      : result("READABLE", "rows", { returned: 1, data: json });
  }
  if (a.status === 204) {
    return kind === "rpc"
      ? result("NOT_READABLE", "executed_no_content", { returned: 0, caveat: "The function ran for a request with no login and returned no content." })
      : result("INCONCLUSIVE", "unexpected_status");
  }

  // From here on the answer is an error. Codes first: they say who decided.
  if (code === "42501") return result("NOT_READABLE", "permission_denied", withCode);
  if (code === "PGRST205" || code === "42P01") {
    const suggestion = suggestionOf(err?.hint);
    return result("NOT_READABLE", "not_found", { ...withCode, ...(suggestion !== undefined ? { suggestion } : {}) });
  }
  if (code === "PGRST202" || code === "42883") {
    // With arguments missing, PostgREST names the signatures it does know: the function exists and wants arguments.
    return /Perhaps you meant/i.test(err?.hint ?? "")
      ? result("INCONCLUSIVE", "needs_arguments", {
          ...withCode,
          caveat: "The server says this function exists but takes arguments. No arguments were invented, so it was not called.",
        })
      : result("NOT_READABLE", "not_found", withCode);
  }
  if (code === "PGRST106") return result("NOT_READABLE", "schema_not_exposed", withCode);
  if (code === "25006") return result("INCONCLUSIVE", "read_only_refused", { ...withCode, caveat: "The function tried to write. A GET runs read-only, so it was refused; a POST would run it and is not sent." });
  if (code === "PGRST301" || code === "PGRST302" || code === "PGRST303") return result("INCONCLUSIVE", "key_rejected", withCode);
  if (code === "57014") return result("INCONCLUSIVE", "server_error", { ...withCode, caveat: "The query hit the statement timeout." });

  if (a.status === 401 || a.status === 403) {
    // No PostgREST code: the gateway or something in front of it refused the key or the request. Not a statement about data.
    return result("INCONCLUSIVE", "key_rejected", { ...withCode, caveat: "Refused before PostgreSQL decided anything (no SQLSTATE in the answer); this says nothing about the data." });
  }
  if (a.status === 404) {
    return result("INCONCLUSIVE", "not_found", { ...withCode, caveat: "HTTP 404 without a PostgREST error code: this may not be the PostgREST route." });
  }
  if (a.status === 405) return result("NOT_READABLE", "method_not_allowed", { ...withCode, caveat: "The route does not accept GET. A POST-only read cannot be tested through the guard." });
  if (a.status === 429) return result("INCONCLUSIVE", "rate_limited", withCode);
  if (a.status >= 500) return result("INCONCLUSIVE", "server_error", withCode);
  if (a.status >= 400) return result("INCONCLUSIVE", "bad_request", withCode);
  return result("INCONCLUSIVE", "unexpected_status", withCode);
}

/**
 * A read of an application route or an Edge Function with no login. Unlike PostgREST there is no error vocabulary here:
 * a 401 or 403 from an app that asks for a login IS the protection working.
 */
export function classifyEndpoint(a: Answer): Classified {
  if (a.status >= 200 && a.status < 300 && a.status !== 204) {
    const parsed = parseJson(a.body);
    if (!parsed.ok) {
      return result("INCONCLUSIVE", isHtml(a) ? "html_fallback" : "not_json", {
        caveat: isHtml(a) ? "An HTML page, most likely the app's catch-all, not an API answer." : "A 2xx answer that is not JSON; it was not read for content.",
      });
    }
    const v = parsed.value;
    const empty = v === null || v === "" || (Array.isArray(v) && v.length === 0) || (typeof v === "object" && !Array.isArray(v) && Object.keys(v as object).length === 0);
    if (empty) return result("NOT_READABLE", "empty", { returned: 0, caveat: "A 2xx answer with no data." });
    return result("READABLE", "rows", { returned: Array.isArray(v) ? v.length : 1, data: v });
  }
  if (a.status === 204) return result("NOT_READABLE", "executed_no_content", { returned: 0 });
  if (a.status >= 300 && a.status < 400) {
    const to = a.headers["location"] ?? "";
    return /login|signin|sign-in|auth/i.test(to) ? result("NOT_READABLE", "unauthorized", { caveat: "Redirected to a sign-in page." }) : result("INCONCLUSIVE", "redirect");
  }
  if (a.status === 401 || a.status === 403) {
    return result("NOT_READABLE", "unauthorized", { caveat: "The route asked for a login. An Edge Function called with a publishable key (which is not a JWT) also answers 401 when it verifies JWTs." });
  }
  if (a.status === 404) return result("NOT_READABLE", "not_found");
  if (a.status === 405) return result("NOT_READABLE", "method_not_allowed", { caveat: "The route does not accept GET. A POST-only read cannot be tested through the guard." });
  if (a.status === 429) return result("INCONCLUSIVE", "rate_limited");
  if (a.status >= 500) return result("INCONCLUSIVE", "server_error");
  return result("INCONCLUSIVE", "bad_request");
}

/**
 * The control request asks for a table that cannot exist. A server that accepted the key answers 404 with PGRST205 (or
 * 42P01 on older PostgREST). A rejected key answers 401/403 or a JWT error. Anything else leaves the key unproven.
 */
export function classifyControl(a: Answer): "accepted" | "rejected" | "unknown" {
  const parsed = parseJson(a.body);
  const code = serverCode(parsed.ok ? errorFields(parsed.value) : null);
  if (a.status === 404 && (code === "PGRST205" || code === "42P01")) return "accepted";
  if (code === "PGRST301" || code === "PGRST302" || code === "PGRST303") return "rejected";
  if (a.status === 401 || a.status === 403) return "rejected";
  return "unknown";
}

export interface ContentRange {
  /** First and last row index of the answer, null for `*`. */
  range: [number, number] | null;
  /** Total rows the server counted, null when it did not count (`/*`). */
  total: number | null;
}

/** `0-2/321`, `0-2/*`, `*\/0`. Anything else is null. */
export function parseContentRange(value: string | undefined): ContentRange | null {
  if (value === undefined) return null;
  const m = /^(?:(\d{1,15})-(\d{1,15})|\*)\/(\d{1,15}|\*)$/.exec(value.trim());
  if (m === null) return null;
  const range: [number, number] | null = m[1] !== undefined && m[2] !== undefined ? [Number(m[1]), Number(m[2])] : null;
  return { range, total: m[3] === "*" || m[3] === undefined ? null : Number(m[3]) };
}
