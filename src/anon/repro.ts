import type { CountEstimate, Outcome, Reproduction, Verdict } from "./types.js";

// Reproduction builder. The request a result rests on is described once, as a RequestSpec, and both the real headers the
// tool sends and the curl line the owner runs are made from that one description. They cannot drift apart.
//
// The key never appears. The curl line reads it from $ANON_KEY. The publishable key is public by design, but a report is
// a document that gets forwarded, and the rule of the whole tool is that a key is shown only as a fingerprint.

export type KeyMode = "none" | "apikey" | "apikey+bearer";

export interface RequestSpec {
  url: string;
  keyMode: KeyMode;
  method?: "GET" | "POST";
  /** JSON request body for the tightly allowlisted read-only POST endpoints. */
  body?: string;
  /** Headers other than the key: Prefer, Accept-Profile, Content-Profile, Content-Type. */
  extra: Readonly<Record<string, string>>;
  /** Env var name for the apikey header in curl output. Defaults to ANON_KEY. */
  keyVar?: string;
  /** Env var name for the Authorization Bearer header when distinct from apikey (e.g. USER_A_TOKEN). */
  bearerVar?: string;
}

export const KEY_VAR = "ANON_KEY";

/** The headers to send. `key` is needed unless keyMode is "none". Pass `bearer` when Authorization uses a user JWT separate from apikey. */
export function headersFor(spec: RequestSpec, key?: string, bearer?: string): Record<string, string> {
  const h: Record<string, string> = { ...spec.extra };
  if (spec.keyMode !== "none") {
    if (key === undefined) throw new Error("headersFor: the request carries a key and none was given");
    h["apikey"] = key;
    if (spec.keyMode === "apikey+bearer") h["Authorization"] = `Bearer ${bearer ?? key}`;
  } else if (bearer !== undefined) {
    h["Authorization"] = `Bearer ${bearer}`;
  }
  return h;
}

/** Single-quote a string for a POSIX shell. */
export function shellQuote(s: string): string {
  return `'${s.replace(/'/g, `'\\''`)}'`;
}

/** The request as one copy-paste curl command, the key and token read from the environment. */
export function curlFor(spec: RequestSpec): string {
  const keyVar = spec.keyVar ?? KEY_VAR;
  const bearerVar = spec.bearerVar ?? keyVar;
  const method = spec.method ?? "GET";
  const lines = [`curl -sS -i ${shellQuote(spec.url)}`];
  if (method !== "GET") lines.push(`-X ${method}`);
  if (spec.keyMode !== "none") lines.push(`-H "apikey: $${keyVar}"`);
  if (spec.keyMode === "apikey+bearer") lines.push(`-H "Authorization: Bearer $${bearerVar}"`);
  else if (spec.bearerVar !== undefined) lines.push(`-H "Authorization: Bearer $${spec.bearerVar}"`);
  for (const [k, v] of Object.entries(spec.extra)) {
    if (spec.body !== undefined && k.toLowerCase() === "content-type") continue;
    lines.push(`-H ${shellQuote(`${k}: ${v}`)}`);
  }
  if (spec.body !== undefined) {
    lines.push(`-H 'content-type: application/json'`);
    lines.push(`--data ${shellQuote(spec.body)}`);
  }
  return lines.join(" \\\n  ");
}

export interface ReproInput {
  verdict: Verdict;
  outcome: Outcome;
  httpStatus: number | null;
  returned: number | null;
  count?: CountEstimate | undefined;
  code?: string | undefined;
  /** "row" for tables, "item" for functions and routes. */
  noun?: "row" | "item";
}

const SAID: Readonly<Record<Outcome, string>> = {
  rows: "data came back",
  empty: "an empty answer came back",
  permission_denied: "PostgreSQL refused the anonymous role",
  unauthorized: "the route asked for a login",
  not_found: "no such resource is exposed",
  schema_not_exposed: "the schema is not exposed",
  method_not_allowed: "the route does not take GET",
  needs_arguments: "the function exists and needs arguments",
  executed_no_content: "the function ran and returned nothing",
  read_only_refused: "the function tried to write and was refused",
  key_rejected: "the key or the request was refused before the data was looked at",
  bad_request: "the request was refused as malformed",
  rate_limited: "the server rate-limited the request",
  server_error: "the server failed",
  not_json: "the answer was not JSON",
  html_fallback: "an HTML page came back, not an API answer",
  redirect: "the route redirected",
  unexpected_shape: "the answer had an unexpected shape",
  unexpected_status: "the answer had an unexpected status",
  failed: "the request could not be completed",
  not_reached: "the run stopped before this request",
};

function describeCount(c: CountEstimate | undefined): string {
  if (c === undefined) return "";
  return ` About ${c.lowerBound ? "at least " : ""}${c.value} ${c.value === 1 ? "row" : "rows"} in total (${c.basis === "header" ? "from Content-Range" : c.basis === "sample" ? "all rows fit in the sample" : "found by paging"}).`;
}

/** One-line binary reading plus what to look for. */
export function buildReproduction(spec: RequestSpec, r: ReproInput): Reproduction {
  const noun = r.noun ?? "row";
  const status = r.httpStatus === null ? "no answer" : `HTTP ${r.httpStatus}`;
  const code = r.code !== undefined ? `, error code ${r.code}` : "";
  const n = r.returned !== null && r.returned > 0 ? `${r.returned} ${noun}${r.returned === 1 ? "" : "s"}, ` : "";
  const verdict = `${r.verdict}: ${status}${code}; ${n}${SAID[r.outcome]}.${describeCount(r.count)}`;
  const key = spec.keyMode === "none" ? "" : `Set ${KEY_VAR} to the project's publishable (anon) key first. `;
  const expect =
    `${key}This is READABLE if the body holds data (a non-empty JSON ${noun === "row" ? "array" : "value"}). ` +
    `An empty body, or an error with code 42501, 401 from the app, or 404, means a stranger got nothing.`;
  return { curl: curlFor(spec), verdict, expect };
}
