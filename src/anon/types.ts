// Phase 4 result types. The report is the one place where what a stranger could read becomes something that may be written
// to disk, so it is held to the evidence rule: counts, column names, categories and verdicts, never a value from a row.

/**
 * READABLE      a request with no login returned data.
 * NOT_READABLE  the server answered and returned nothing, or refused with a reason that only a working key can produce.
 * INCONCLUSIVE  the answer says nothing about access (key rejected, rate limit, server error, a page that is not an API).
 */
export type Verdict = "READABLE" | "NOT_READABLE" | "INCONCLUSIVE";

export type Outcome =
  /** A 2xx answer that holds data. */
  | "rows"
  /** A 2xx answer that holds no data. An empty table and row level security hiding every row look the same from outside. */
  | "empty"
  /** PostgreSQL refused the role the key maps to (SQLSTATE 42501). Only a key the server accepted can produce this. */
  | "permission_denied"
  /** A route or function refused a request without a login (401/403 from something that is not PostgREST). */
  | "unauthorized"
  /** No such table, view or function is exposed. */
  | "not_found"
  /** The schema is not in the project's exposed list (PGRST106). */
  | "schema_not_exposed"
  /** The route does not take GET. POST-only reads cannot be tested through the guard. */
  | "method_not_allowed"
  /** A function exists (the server said so) but needs arguments; none can be invented. */
  | "needs_arguments"
  /** A function ran and returned no content. */
  | "executed_no_content"
  /** The function tried to write inside a read-only transaction. */
  | "read_only_refused"
  /** The gateway or PostgREST rejected the key itself. Says nothing about the data. */
  | "key_rejected"
  | "bad_request"
  | "rate_limited"
  | "server_error"
  /** A 2xx answer that is not JSON. */
  | "not_json"
  /** An HTML page where an API answer was expected (single-page-app catch-all). */
  | "html_fallback"
  | "redirect"
  | "unexpected_shape"
  | "unexpected_status"
  /** The request could not be sent or answered (transport failure, refused by the guard, could not be recorded). */
  | "failed"
  /** The run stopped before this resource was reached. */
  | "not_reached";

export type ResourceKind = "table" | "rpc" | "edge_function" | "api_path";

export type SensitivityLevel = "none" | "low" | "medium" | "high";

export const CATEGORIES = [
  "credential",
  "payment",
  "identity_document",
  "health",
  "special_category",
  "email",
  "phone",
  "address",
  "name",
  "birth_date",
  "ip_address",
  "geolocation",
  "personal_text",
  "financial",
  "user_identifier",
] as const;
export type Category = (typeof CATEGORIES)[number];

export interface ColumnFinding {
  name: string;
  categories: Category[];
  /** How it was recognised: by the column name, by the shape of a value, or by the name of the table. */
  via: ("name" | "value" | "table")[];
}

export interface Sensitivity {
  level: SensitivityLevel;
  categories: Category[];
  /** Only columns that matched something. Never a value. */
  columns: ColumnFinding[];
  /** Categories the name of the table alone points to (a table called `patients` is about health). */
  tableSignals: Category[];
  /** How many rows the finding rests on. */
  rowsLooked: number;
}

export interface CountEstimate {
  value: number;
  /**
   * "header": Content-Range of a request sent with `Prefer: count=estimated`. Exact below the server's max-rows, a planner
   * estimate above it.
   * "pagination": found by asking for one row at a few offsets (used only when the server ignored the count header).
   * "sample": the answer held fewer rows than were asked for, so it held all of them.
   */
  basis: "header" | "pagination" | "sample";
  /** true: at least this many (the probe budget ran out before the end was found). */
  lowerBound: boolean;
}

export interface Reproduction {
  /** The request, copy-paste ready. The key is the shell variable $ANON_KEY, never its value. */
  curl: string;
  /** The binary reading of that request, in one line. */
  verdict: string;
  /** What to look for when running it, so the owner can confirm or refute the result. */
  expect: string;
}

export interface ResourceResult {
  kind: ResourceKind;
  /** HTTP method and API surface used when more than one transport can test the same resource. */
  method?: "GET" | "POST";
  transport?: "postgrest" | "graphql" | "application_route";
  name: string;
  schema?: string;
  /** Project ref for Supabase resources, origin for app routes. */
  target: string;
  verdict: Verdict;
  outcome: Outcome;
  /** Error code from the server (PostgREST / PostgreSQL), when the answer carried one. Never a message. */
  code?: string;
  httpStatus: number | null;
  /** Rows (or items) in the first HTTP response. Table sensitivity may use a second bounded sample request. */
  returned: number | null;
  count?: CountEstimate;
  /** Column names seen in the answer. */
  columns?: string[];
  sensitivity?: Sensitivity;
  /** Names a server error suggested for a misspelt resource. Not probed. */
  serverSuggestion?: string;
  /** What this verdict cannot tell. */
  caveat?: string;
  /** Ledger correlation ids of the requests behind this result: look them up with `verify`. */
  correlationIds: string[];
  reproduction?: Reproduction;
  /**
   * How the name came to be asked about when the app's own code did not spell it out: "server_hint" is a name the server
   * itself offered in an error ("Perhaps you meant the table ..."), "guess" is a common table name from the built-in list.
   * Absent for a name taken from the code or given with --table.
   */
  source?: "server_hint" | "guess";
}

export interface KeyControl {
  status: "accepted" | "rejected" | "unknown";
  httpStatus: number | null;
  /** First 12 hex characters of the key's sha256, the same fingerprint the inventory uses. */
  fingerprint: string;
  format: "sb_publishable" | "jwt";
  correlationId: string;
}

export interface ProjectReport {
  ref: string;
  host: string;
  keyControl: KeyControl | null;
  /** Why no resource was tested, when none was. */
  stopped?: string;
  results: ResourceResult[];
  /** Present when --guess-tables ran. Guessed names the server says do not exist are counted here and not listed one by one. */
  guessed?: { tried: number; notFound: number; stoppedEarly?: string };
}

export interface AnonReport {
  schema: 1;
  tool: string;
  startedAt: string;
  finishedAt: string;
  /** false when the run stopped early; `aborted` or a project's `stopped` says why. */
  complete: boolean;
  aborted?: { code: string; message: string };
  requests: { attempted: number; cap: number };
  /** The ledger's last line when the run ended. Put it in the delivered report: a ledger cut short later no longer ends there. */
  ledgerHead?: { seq: number; sha256: string };
  summary: {
    tested: number;
    readable: number;
    notReadable: number;
    inconclusive: number;
    /** Readable resources whose rows hold something in a medium or high category. */
    readableSensitive: number;
    highestLevel: SensitivityLevel;
  };
  projects: ProjectReport[];
  /** Explicit discovery coverage so the report never implies a complete schema scan when only code/hints/guesses were probed. */
  discoveryCoverage?: {
    fromCode: number;
    fromExtraFlag: number;
    fromServerHints: number;
    fromGuesses: number;
    /** Unique known table names from code and --table, not guessed names. */
    discoveredTables: number;
    /** Known table names that received at least one bounded probe. */
    testedDiscoveredTables: number;
    /** Known table names that were planned but never reached. */
    unreachedDiscoveredTables: number;
    /** 0-100, or null when no tables were discovered. */
    discoveredCoveragePercent: number | null;
    note: string;
  };
  notTested: string[];
}
