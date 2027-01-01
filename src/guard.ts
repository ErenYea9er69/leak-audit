import { existsSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileBudget, memoryBudget, type BudgetStore } from "./budget.js";
import {
  ActionNotAllowedError,
  InvalidRequestError,
  KillSwitchError,
  LimitViolationError,
  OutOfScopeError,
  PlatformBlockedError,
  StrangerTestError,
  TransportError,
} from "./errors.js";
import { hostMatches, isBlockedHost, isBlockedPath, isPlatformSupabaseHost, restPath } from "./platform.js";
import { createPinnedTransport } from "./pinned.js";
import { classifyKey } from "./recon/keys.js";
import { isPublicAddress, resolveAll } from "./resolve.js";
import { assertValidated, assertWindowOpen, engagementId, scopeSource, type Scope } from "./scope.js";
import { VERSION } from "./version.js";
import { MAX_RESPONSE_ROW_LIMIT } from "./limits.js";

const READ_METHODS = new Set(["GET", "HEAD", "OPTIONS"]);
const WRITE_METHODS = new Set(["POST", "PUT", "PATCH", "DELETE"]);
// Headers that could change the method, the row window, the path or the apparent client behind the guard's back,
// or that the HTTP stack must set itself.
const FORBIDDEN_HEADERS = new Set([
  "host", "range",
  "x-http-method", "x-http-method-override", "x-method-override",
  "x-original-url", "x-rewrite-url", "x-forwarded-host", "x-forwarded-server", "x-forwarded-path",
  "x-forwarded-prefix", "x-forwarded-uri", "x-host", "forwarded",
  "x-forwarded-for", "x-real-ip", "x-client-ip", "true-client-ip", "cf-connecting-ip", "x-originating-ip",
  "content-length", "transfer-encoding", "connection", "keep-alive", "upgrade", "te", "trailer", "expect",
  "proxy-authorization", "proxy-connection",
]);
// PostgREST picks the schema from these headers, so on a write they can redirect it from the declared canary table
// to a same-named table in another exposed schema.
// The same override, spelled as a query parameter (Rails, Laravel, Express with method-override and others read it): a
// GET that the guard approved as a read could be executed by the server as a DELETE.
const METHOD_OVERRIDE_PARAMS = new Set(["_method", "_http_method", "x-http-method", "x-http-method-override", "x-method-override"]);
const SCHEMA_HEADERS = new Set(["accept-profile", "content-profile"]);
const HEADER_NAME_RE = /^[a-z0-9!#$%&'*+.^_`|~-]+$/;
const HEADER_VALUE_BAD_RE = /[\u0000-\u0008\u000a-\u001f\u007f]/;
const MAX_HEADERS = 30;
const MAX_HEADER_VALUE = 8192;
const MAX_BODY_BYTES = 64 * 1024;
const MAX_LIMIT = MAX_RESPONSE_ROW_LIMIT;
// The ledger refuses a URL longer than 8192 characters after masking. A request that long would be sent and its answer then
// dropped as unrecordable, so it is refused here, before it costs anything. Nothing this tool asks for comes close.
const MAX_URL_CHARS = 4096;
// `Prefer: count=exact` makes PostgreSQL count every row of the table. On a client's production database that is a load
// the tool has no right to create. `count=estimated` and `count=planned` read planner statistics and are allowed.
const COUNT_EXACT = /(?:^|[,;\s])count[ \t]*=[ \t]*"?exact"?(?:$|[,;\s])/i;
// PostgREST query parameters that shape a result but do not select rows. Anything else in a query is a column filter.
const NON_FILTER_PARAMS = new Set(["select", "order", "limit", "offset", "columns", "on_conflict", "apikey"]);
const MAX_RESPONSE_BYTES = 5 * 1024 * 1024;
const TIMEOUT_MS = 15_000;

export interface GuardRequest {
  method?: string;
  url: string;
  headers?: Record<string, string>;
  body?: string;
}

/** A request the policy accepted, normalised. Nothing has been sent. */
export interface Approved {
  method: string;
  url: string;
  headers: Record<string, string>;
  body?: string;
}

export interface GuardResponse {
  requestId: number;
  sentAt: number;
  method: string;
  url: string;
  status: number;
  headers: Record<string, string>;
  body: string;
  truncated: boolean;
}

export interface GuardOptions {
  /** The only network boundary. Defaults to global fetch. Tests inject a recorder. */
  transport?: typeof fetch;
  now?: () => number;
  sleep?: (ms: number) => Promise<void>;
  /** If this file exists, the kill switch is engaged. Once seen, it stays engaged. Default: STOP next to the scope file. */
  killFile?: string;
  /**
   * Where the request count and pacing are kept so they survive new guards and new processes.
   * Default: `<scope file>.usage.json` for a scope from loadScope; shared in memory for one from parseScope.
   */
  usageFile?: string;
  /**
   * Returns every IP a host resolves to. Each request is refused if any address is not public.
   * Default: the OS resolver, used whenever the real network transport is used. Tests that inject a transport skip it.
   * This is an early, friendly refusal. The check that holds is the one inside the real transport's own connection.
   */
  resolveHost?: (host: string) => Promise<readonly string[]>;
}

export interface Guard {
  /** Policy only: throws a typed error or returns the normalised request. No network, no budget used. */
  evaluate(req: GuardRequest): Approved;
  /** The one function every check sends traffic through. */
  request(req: GuardRequest): Promise<GuardResponse>;
  kill(reason?: string): void;
  stats(): { sent: number; remaining: number; killed: boolean };
}

// Scopes built in memory share one budget per scope object, however many guards are created from it.
const memoryStores = new WeakMap<Scope, BudgetStore>();

/** Origin and path only. Query strings carry apikey= and tokens, so they never go into an error message. */
function safeUrl(u: URL): string {
  return `${u.origin}${u.pathname}${u.search ? "?…" : ""}`;
}

/**
 * Names of every embedded resource in a PostgREST `select`, as the dotted path its `.limit` parameter uses.
 * Returns null when the text cannot be parsed, which the caller treats as a refusal.
 */
export function embedPaths(select: string): string[] | null {
  const paths: string[] = [];
  const stack: (string | null)[] = []; // null marks an aggregate such as count() or price.sum()
  let token = "";
  for (const ch of select) {
    if (ch === "(") {
      const [head = ""] = token.trim().split("!");
      const colon = head.indexOf(":");
      const name = colon === -1 ? head : head.slice(colon + 1);
      const label = colon === -1 ? head : head.slice(0, colon);
      if (/(?:^|\.)(?:count|sum|avg|max|min)$/.test(name)) {
        stack.push(null);
      } else {
        if (label === "" || /[^A-Za-z0-9_.*-]/.test(label)) return null;
        const path = [...stack.filter((s): s is string => s !== null), label].join(".");
        paths.push(path);
        stack.push(label);
      }
      token = "";
    } else if (ch === ")") {
      if (stack.length === 0) return null;
      stack.pop();
      token = "";
    } else if (ch === ",") {
      token = "";
    } else {
      token += ch;
    }
  }
  return stack.length === 0 ? paths : null;
}

export function createGuard(scope: Scope, opts: GuardOptions = {}): Guard {
  assertValidated(scope);

  const now = opts.now ?? Date.now;
  const sleep = opts.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms)));
  const realNetwork = opts.transport === undefined;
  // On the real network the address check happens inside the connection itself (pinned.ts), so DNS cannot change between check and connect.
  const transport = opts.transport ?? (createPinnedTransport() as typeof fetch);
  if (realNetwork && process.env["NODE_TLS_REJECT_UNAUTHORIZED"] === "0") {
    throw new InvalidRequestError("NODE_TLS_REJECT_UNAUTHORIZED=0 disables certificate checks; evidence from an unverified connection is worthless");
  }
  const resolveHost = opts.resolveHost ?? (realNetwork ? resolveAll : undefined);

  const actions = new Set<string>(scope.allowed_actions);
  const canary = new Set<string>(scope.canary_tables);
  const readOnlyPostRpcs = new Set<string>((scope.read_only_post_rpcs ?? []).map((r) => r.toLowerCase()));
  const projectHosts = scope.targets.supabase_projects.map((ref) => `${ref}.supabase.co`);
  const firebaseProjects = new Set<string>(scope.targets.firebase_projects ?? []);
  const firebaseBuckets = new Set<string>((scope.targets.firebase_buckets ?? []).map((b) => b.toLowerCase()));
  const hostPatterns = [...scope.targets.hosts, ...projectHosts];
  const apiBases = scope.targets.api_bases.map((b) => new URL(b));
  const minIntervalMs = Math.ceil(1000 / scope.limits.max_requests_per_second);
  const userAgent = `stranger-test/${VERSION} (authorized security audit)`;

  const source = scopeSource(scope);
  const killFile = opts.killFile ?? (source !== undefined ? join(dirname(source), "STOP") : undefined);
  const usageFile = opts.usageFile ?? (source !== undefined ? `${source}.usage.json` : undefined);
  const limits = { max: scope.limits.max_requests, intervalMs: minIntervalMs };
  let budget: BudgetStore;
  if (usageFile !== undefined) {
    budget = fileBudget({ ...limits, path: usageFile, engagement: engagementId(scope) });
  } else {
    budget = memoryStores.get(scope) ?? memoryBudget(limits);
    memoryStores.set(scope, budget);
  }

  let killed: string | null = null;
  let queue: Promise<unknown> = Promise.resolve();

  assertWindow();
  assertNotKilled();

  function assertNotKilled(): void {
    if (killed === null && killFile !== undefined && existsSync(killFile)) {
      killed = `kill file ${killFile} present`;
    }
    if (killed !== null) throw new KillSwitchError(`kill switch engaged: ${killed}`);
  }

  function assertWindow(): void {
    assertWindowOpen(scope, now());
  }

  function normalizeMethod(method: string | undefined): string {
    const m = (method ?? "GET").toUpperCase();
    if (!/^[A-Z]{3,10}$/.test(m)) throw new InvalidRequestError(`malformed method: ${method}`);
    return m;
  }

  function parseUrl(raw: string): URL {
    if (typeof raw === "string" && raw.length > MAX_URL_CHARS) throw new InvalidRequestError(`URL is longer than ${MAX_URL_CHARS} characters`);
    let u: URL;
    try {
      u = new URL(raw);
    } catch {
      throw new InvalidRequestError("not a valid URL");
    }
    if (u.protocol !== "https:") throw new InvalidRequestError(`only https is allowed, got ${u.protocol}`);
    if (u.username || u.password) throw new InvalidRequestError("credentials in URLs are not allowed");
    if (u.port) throw new InvalidRequestError("non-default ports are not allowed");
    if (/%2f|%5c|%00/i.test(u.pathname)) throw new InvalidRequestError("encoded slashes and NUL bytes in paths are not allowed");
    u.hash = "";
    return u;
  }

  function assertNotPlatform(u: URL): void {
    if (isBlockedHost(u.hostname) || isPlatformSupabaseHost(u.hostname)) {
      throw new PlatformBlockedError(`${u.hostname} is platform infrastructure and is never touched`);
    }
    if (isBlockedPath(u.pathname)) {
      throw new PlatformBlockedError(`auth endpoints are never touched: ${u.pathname}`);
    }
  }

  function isFirebaseTargetInScope(u: URL): boolean {
    if (firebaseProjects.size === 0 && firebaseBuckets.size === 0) return false;
    const host = u.hostname.toLowerCase();
    if (host === "firestore.googleapis.com") {
      const m = /^\/v1\/projects\/([a-z0-9-]+)\/databases\/\(default\)\/documents(?:\/|$)/i.exec(u.pathname);
      return m !== null && firebaseProjects.has(m[1]!.toLowerCase());
    }
    if (host === "firebasestorage.googleapis.com") {
      const m = /^\/v0\/b\/([^/]+)\/o(?:\/|$)/i.exec(u.pathname);
      if (m === null) return false;
      const bucket = decodeURIComponent(m[1]!).toLowerCase();
      if (firebaseBuckets.has(bucket)) return true;
      for (const proj of firebaseProjects) {
        if (bucket === proj || bucket === `${proj}.appspot.com` || bucket === `${proj}.firebasestorage.app`) {
          return true;
        }
      }
      return false;
    }
    return false;
  }

  function assertInTargets(u: URL): void {
    if (hostPatterns.some((p) => hostMatches(u.hostname, p))) return;
    if (isFirebaseTargetInScope(u)) return;
    const withinBase = apiBases.some((b) => {
      if (u.origin !== b.origin) return false;
      const prefix = b.pathname.endsWith("/") ? b.pathname : `${b.pathname}/`;
      return u.pathname === b.pathname || u.pathname.startsWith(prefix);
    });
    if (!withinBase) throw new OutOfScopeError(`${u.hostname}${u.pathname} is not in the declared targets`);
  }

  // Paths that different servers and proxies read differently are refused rather than guessed at.
  function assertPathShape(u: URL): void {
    if (/\/\/|;|%25/i.test(u.pathname)) {
      throw new InvalidRequestError("empty path segments, semicolons and double-encoded characters are not allowed");
    }
  }

  function canaryTable(u: URL): string | null {
    if (!projectHosts.includes(u.hostname)) return null;
    const m = /^\/rest\/v1\/([a-z_][a-z0-9_]*)$/.exec(u.pathname);
    return m && canary.has(m[1]!) ? m[1]! : null;
  }

  function isReadOnlyPost(method: string, u: URL, body: string | undefined): boolean {
    if (method !== "POST" || body === undefined || !projectHosts.includes(u.hostname)) return false;
    if (Buffer.byteLength(body, "utf8") > 8 * 1024) return false;
    let parsed: unknown;
    try {
      parsed = JSON.parse(body);
    } catch {
      return false;
    }
    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) return false;
    const obj = parsed as Record<string, unknown>;

    // 1. Supabase Storage bucket listing. Only the documented list arguments are accepted,
    // and offset must be zero so the probe cannot walk through a bucket in repeated requests.
    if (/^\/storage\/v1\/object\/list\/[A-Za-z0-9._-]+$/.test(u.pathname)) {
      const allowed = new Set(["prefix", "limit", "offset", "sortBy", "search"]);
      if (Object.keys(obj).some((k) => !allowed.has(k))) return false;
      const lim = obj["limit"];
      const offset = obj["offset"];
      const prefix = obj["prefix"];
      const search = obj["search"];
      const sortBy = obj["sortBy"];
      if (typeof lim !== "number" || !Number.isInteger(lim) || lim < 1 || lim > MAX_LIMIT) return false;
      if (offset !== undefined && offset !== 0) return false;
      if (prefix !== undefined && (typeof prefix !== "string" || prefix.length > 200 || prefix.includes("\\") || prefix.split("/").some((part) => part === ".."))) return false;
      if (search !== undefined && (typeof search !== "string" || search.length > 100)) return false;
      if (sortBy !== undefined) {
        if (typeof sortBy !== "object" || sortBy === null || Array.isArray(sortBy)) return false;
        const sort = sortBy as Record<string, unknown>;
        if (Object.keys(sort).some((k) => !["column", "order"].includes(k))) return false;
        if (sort["column"] !== undefined && !["name", "created_at", "updated_at", "last_accessed_at"].includes(String(sort["column"]))) return false;
        if (sort["order"] !== undefined && !["asc", "desc"].includes(String(sort["order"]).toLowerCase())) return false;
      }
      return true;
    }

    // 2. pg_graphql query. The body must match the runner shape exactly: one Collection, a literal
    // first/last limit 1, and __typename only. It cannot select user columns or pass variables.
    if (u.pathname === "/graphql/v1") {
      if (Object.keys(obj).some((k) => !["query", "operationName", "variables"].includes(k))) return false;
      if (obj["operationName"] !== undefined && (typeof obj["operationName"] !== "string" || obj["operationName"].length > 80)) return false;
      if (obj["variables"] !== undefined && (typeof obj["variables"] !== "object" || obj["variables"] === null || Array.isArray(obj["variables"]) || Object.keys(obj["variables"] as object).length !== 0)) return false;
      const q = obj["query"];
      if (typeof q !== "string" || q.length === 0 || q.length > 4096) return false;
      // Accept only the exact shape emitted by the runner. A generic bounded GraphQL query
      // could still select email, billing or other sensitive fields from three rows.
      const stripped = q.replace(/#[^\n]*/g, " ").trim();
      const safeQuery = /^(?:query\s*)?\{\s*[A-Za-z_][A-Za-z0-9_]*Collection\s*\(\s*(?:first|last)\s*:\s*1\s*\)\s*\{\s*edges\s*\{\s*node\s*\{\s*__typename\s*\}\s*\}\s*\}\s*\}$/;
      if (!safeQuery.test(stripped)) return false;
      return true;
    }

    // 3. SQL-reviewed read-only RPC. The scope allowlist is an explicit operator approval; the
    // anon command adds this name only after SQL/catalog evidence says STABLE/IMMUTABLE + set-returning.
    const rpcMatch = /^\/rest\/v1\/rpc\/([A-Za-z_][A-Za-z0-9_]{0,62})$/.exec(u.pathname);
    if (rpcMatch !== null && readOnlyPostRpcs.has(rpcMatch[1]!.toLowerCase())) {
      const lim = u.searchParams.get("limit");
      if (lim === null || !/^\d{1,3}$/.test(lim) || Number(lim) < 1 || Number(lim) > MAX_LIMIT) return false;
      if ([...u.searchParams.keys()].some((k) => k !== "limit")) return false;
      // The runner sends no args. Argument-bearing calls could trigger unusual extension or
      // remote side effects even when PostgreSQL sees a STABLE/IMMUTABLE function.
      return Object.keys(obj).length === 0;
    }

    return false;
  }

  function assertAction(method: string, u: URL, body: string | undefined, requestHeaders?: Record<string, string>): void {
    if (body !== undefined) {
      if (typeof body !== "string") throw new InvalidRequestError("body must be a string");
      if (Buffer.byteLength(body, "utf8") > MAX_BODY_BYTES) throw new InvalidRequestError(`body is larger than ${MAX_BODY_BYTES} bytes`);
    }
    if (READ_METHODS.has(method)) {
      if (!actions.has("read")) throw new ActionNotAllowedError("read is not in allowed_actions");
      if (body !== undefined) throw new ActionNotAllowedError(`${method} with a body is not allowed`);
      return;
    }
    if (isReadOnlyPost(method, u, body)) {
      if (!actions.has("read")) throw new ActionNotAllowedError("read is not in allowed_actions");
      // Approved RPC names come from public-schema SQL/catalog evidence. PostgREST's
      // configured default schema can differ from public, so an RPC POST must pin both
      // the function lookup and response schema explicitly, not merely avoid private headers.
      const normalizedHeaders = new Map(Object.entries(requestHeaders ?? {}).map(([name, value]) => [name.toLowerCase(), value]));
      for (const [name, value] of normalizedHeaders) {
        if (SCHEMA_HEADERS.has(name) && (typeof value !== "string" || value.trim().toLowerCase() !== "public")) {
          throw new ActionNotAllowedError(`${name} on an approved read-only POST may only select the public schema`);
        }
      }
      if (/^\/rest\/v1\/rpc\/[A-Za-z_][A-Za-z0-9_]{0,62}$/.test(u.pathname)) {
        if (normalizedHeaders.get("accept-profile")?.trim().toLowerCase() !== "public" || normalizedHeaders.get("content-profile")?.trim().toLowerCase() !== "public") {
          throw new ActionNotAllowedError("approved read-only RPC POSTs require both Accept-Profile: public and Content-Profile: public");
        }
      }
      return;
    }
    if (WRITE_METHODS.has(method)) {
      if (!actions.has("canary_write")) throw new ActionNotAllowedError(`${method} rejected: scope is read-only`);
      if (canaryTable(u) === null) {
        throw new ActionNotAllowedError(`${method} rejected: ${u.pathname} is not a declared canary table`);
      }
      // An unfiltered PATCH or DELETE (or trivial always-true filter like id=not.is.null) touches every row in the table.
      if (method === "PATCH" || method === "DELETE") {
        const filters = [...u.searchParams.entries()].filter(([k]) => !NON_FILTER_PARAMS.has(k));
        const hasSafeFilter = filters.some(([, v]) => !/^(?:not\.is\.null|neq\.|is\.not\.null)/i.test(v));
        if (!hasSafeFilter) {
          throw new ActionNotAllowedError(`${method} on a canary table needs a narrow row filter such as id=eq.<value>; broad/missing filters would change every row`);
        }
      }
      return;
    }
    throw new ActionNotAllowedError(`method ${method} is not allowed`);
  }

  function assertLimit(method: string, u: URL): void {
    for (const key of new Set(u.searchParams.keys())) {
      if (key !== "limit" && !key.endsWith(".limit")) continue;
      const values = u.searchParams.getAll(key);
      const v = values[0] ?? "";
      if (values.length !== 1 || !/^\d{1,3}$/.test(v) || Number(v) > MAX_LIMIT) {
        throw new LimitViolationError(`${key} must be a single integer <= ${MAX_LIMIT}`);
      }
    }
    // Decoded and case-folded, so /%72est/v1/x, /REST/v1/x and /rest/v1/%78 are all recognised as table reads.
    // HEAD is held to the same rule as GET: PostgREST plans and runs the query for a HEAD and only drops the body.
    if ((method !== "GET" && method !== "HEAD") || restPath(u.pathname) === null) return;
    if (!u.searchParams.has("limit")) throw new LimitViolationError(`${method} ${u.pathname} requires limit<=${MAX_LIMIT}`);
    for (const select of u.searchParams.getAll("select")) {
      const paths = embedPaths(select);
      if (paths === null) throw new LimitViolationError("select could not be parsed; refusing a read it cannot bound");
      for (const p of paths) {
        if (!u.searchParams.has(`${p}.limit`)) {
          throw new LimitViolationError(`embedded resource ${p} needs ${p}.limit<=${MAX_LIMIT}, otherwise each row drags in all its children`);
        }
      }
    }
  }

  // This tool shows what a STRANGER can do. A key that bypasses row level security (a service_role JWT, an sb_secret_ key)
  // would turn every answer into something no stranger could get, so it is never sent, whoever passes it in. The whole
  // value is scanned, not just its start: a secret key inside a Cookie header, a `Bearer` pair or a longer string is
  // still a secret key.
  const SECRET_PREFIX_RE = /sb_secret_[A-Za-z0-9_-]{8,}/;
  const JWT_RE = /eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*/g;
  function assertNoSecretKey(value: string, where: string): void {
    const refuse = (): never => {
      throw new InvalidRequestError(`${where} carries a secret-class key (service_role or sb_secret_); the guard never sends one`);
    };
    if (SECRET_PREFIX_RE.test(value)) refuse();
    if (!value.includes("eyJ")) return;
    for (const m of value.matchAll(JWT_RE)) if (classifyKey(m[0], 0)?.class === "secret") refuse();
  }

  function assertQuerySafe(u: URL): void {
    for (const key of u.searchParams.keys()) {
      if (METHOD_OVERRIDE_PARAMS.has(key.toLowerCase())) throw new InvalidRequestError(`query parameter ${key} can change the method on the server and is not allowed`);
    }
    for (const [key, value] of u.searchParams) assertNoSecretKey(value, `query parameter ${key}`);
  }

  function buildHeaders(h: Record<string, string> | undefined, method: string): Record<string, string> {
    const entries = Object.entries(h ?? {});
    if (entries.length > MAX_HEADERS) throw new InvalidRequestError(`more than ${MAX_HEADERS} headers`);
    const out: Record<string, string> = { "user-agent": userAgent };
    for (const [k, v] of entries) {
      const key = k.toLowerCase();
      if (!HEADER_NAME_RE.test(key)) throw new InvalidRequestError(`header name ${JSON.stringify(k)} is not valid`);
      if (FORBIDDEN_HEADERS.has(key)) throw new InvalidRequestError(`header ${k} is not allowed`);
      if (typeof v !== "string" || HEADER_VALUE_BAD_RE.test(v) || v.length > MAX_HEADER_VALUE) {
        throw new InvalidRequestError(`header ${k} has an invalid value`);
      }
      assertNoSecretKey(v, `header ${k}`);
      if (key === "prefer" && COUNT_EXACT.test(v)) throw new InvalidRequestError("Prefer: count=exact is not allowed; use count=estimated, which does not count every row");
      if (SCHEMA_HEADERS.has(key) && WRITE_METHODS.has(method) && v.trim() !== "public") {
        throw new InvalidRequestError(`header ${k} may only be "public" on a write: canary tables are declared in the public schema`);
      }
      if (key !== "user-agent") out[key] = v;
    }
    return out;
  }

  function evaluate(req: GuardRequest): Approved {
    assertNotKilled();
    assertWindow();
    const method = normalizeMethod(req.method);
    const url = parseUrl(req.url);
    assertNotPlatform(url);
    assertInTargets(url);
    assertPathShape(url);
    assertQuerySafe(url);
    assertAction(method, url, req.body, req.headers);
    assertLimit(method, url);
    if (req.body !== undefined) assertNoSecretKey(req.body, "request body");
    const headers = buildHeaders(req.headers, method);
    return { method, url: url.href, headers, ...(req.body !== undefined ? { body: req.body } : {}) };
  }

  // Catches a declared host that points into the operator's own network (loopback, RFC 1918, cloud metadata).
  // A DNS-rebinding host can still answer differently at connect time; run the tool from a network with no route to
  // internal ranges if the scope file comes from someone you do not trust.
  async function assertPublicTarget(host: string): Promise<void> {
    if (resolveHost === undefined) return;
    let addresses: readonly string[];
    try {
      addresses = await resolveHost(host);
    } catch (cause) {
      throw new TransportError(`DNS lookup for ${host} failed: ${(cause as Error).message}`);
    }
    if (addresses.length === 0 || addresses.some((a) => !isPublicAddress(a))) {
      throw new OutOfScopeError(`${host} resolves to a non-public address; refusing to connect`);
    }
  }

  async function readCapped(res: Response): Promise<{ text: string; truncated: boolean }> {
    if (!res.body) return { text: "", truncated: false };
    const reader = res.body.getReader();
    const chunks: Uint8Array[] = [];
    let total = 0;
    let truncated = false;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.length;
      if (total > MAX_RESPONSE_BYTES) {
        chunks.push(value.subarray(0, value.length - (total - MAX_RESPONSE_BYTES)));
        truncated = true;
        await reader.cancel();
        break;
      }
      chunks.push(value);
    }
    return { text: Buffer.concat(chunks).toString("utf8"), truncated };
  }

  async function send(req: GuardRequest): Promise<GuardResponse> {
    const approved = evaluate(req);
    const target = new URL(approved.url);
    await assertPublicTarget(target.hostname);

    // Consumes one request from the shared budget and returns the earliest time the rate cap allows it.
    const { requestId, slotAt } = budget.reserve(now());
    const wait = slotAt - now();
    if (wait > 0) await sleep(wait);
    assertNotKilled();
    assertWindow();

    const sentAt = now();
    let res: Response;
    try {
      res = await transport(approved.url, {
        method: approved.method,
        headers: approved.headers,
        body: approved.body,
        redirect: "manual", // a redirect to another host must come back through request() and be judged again
        signal: AbortSignal.timeout(TIMEOUT_MS),
      });
    } catch (cause) {
      if (cause instanceof StrangerTestError) throw cause; // a refusal made at connect time keeps its own code
      throw new TransportError(`${approved.method} ${safeUrl(target)} failed: ${(cause as Error).message}`);
    }
    let capped: { text: string; truncated: boolean };
    try {
      capped = await readCapped(res);
    } catch (cause) {
      throw new TransportError(`${approved.method} ${safeUrl(target)} failed while reading the response: ${(cause as Error).message}`);
    }
    return {
      requestId,
      sentAt,
      method: approved.method,
      url: approved.url,
      status: res.status,
      headers: Object.fromEntries(res.headers.entries()),
      body: capped.text,
      truncated: capped.truncated,
    };
  }

  return {
    evaluate,
    request(req) {
      // One request at a time: budget, pacing and kill checks cannot race.
      const run = queue.then(() => send(req));
      queue = run.catch(() => undefined);
      return run;
    },
    kill(reason = "operator") {
      killed ??= reason;
    },
    stats() {
      const sent = budget.used();
      return { sent, remaining: Math.max(0, scope.limits.max_requests - sent), killed: killed !== null };
    },
  };
}
