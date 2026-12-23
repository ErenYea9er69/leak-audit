import { randomBytes, randomInt } from "node:crypto";
import type { Guard } from "../guard.js";
import type { Ledger } from "../ledger.js";
import type { Recorder } from "../recorder.js";
import type { Redactor } from "../redact.js";
import { createFetcher, ReconAbort, type Fetcher, type Got } from "../recon/fetcher.js";
import type { Handoff, Inventory } from "../recon/inventory.js";
import { classifyControl, classifyEndpoint, classifyRead, parseContentRange, type Answer, type Classified } from "./classify.js";
import { buildReproduction, headersFor, type KeyMode, type RequestSpec } from "./repro.js";
import { collectValues, sanitizeReport } from "./report.js";
import { classifySensitivity, columnsOf, maxLevel } from "./sensitivity.js";
import type { AnonReport, CountEstimate, KeyControl, ProjectReport, ResourceKind, ResourceResult, SensitivityLevel } from "./types.js";
import { VERSION } from "../version.js";

// Phase 4: the Stranger Test itself. For each resource the app's own code names, ask the backend the way a stranger
// would (the publishable key and no session) and record whether data came back.
//
// What this section sends, all of it through the guard:
//   * GET /rest/v1/<table>?select=*&limit=1        first row + one bounded follow-up sample request (combined <= 3)
//   * POST /graphql/v1                            pg_graphql query selecting __typename only, every Collection capped at 3
//   * POST /rest/v1/rpc/<function>?limit=3         SQL/catalog verified stable RPCs, allowlisted and pinned to public schema
//   * with --endpoints only: GET of app/Edge routes; these may have side effects and are opt-in.
// Server Actions stay untested: their request payloads and server-side effects cannot be proven read-only from a route name.
// It sends no key other than the publishable key from the deployed app.
//
// Before reading anything it makes one control request for a table that cannot exist. A server that accepted the key
// answers 404 PGRST205; a server that rejected it answers 401. Without that, a stale or mistyped key would turn every
// table into "refused" and the report would say nothing was readable. A key the server rejects stops the project.

export interface AnonOptions {
  guard: Guard;
  recorder: Recorder;
  redactor: Redactor;
  inventory: Inventory;
  handoff: Handoff;
  /** Only to put the ledger's last line in the report. */
  ledger?: Ledger;
  /** Most requests this section may attempt. Default: 60% of what the guard has left, at most 400. */
  maxRequests?: number;
  /** Rows asked for per table, 1 to 3 (the guard's own ceiling). Default 3. */
  sampleRows?: number;
  /** Also GET the Edge Functions and /api paths the code names. Default false. */
  endpoints?: boolean;
  /** Table names the owner knows about and the code does not spell out. */
  extraTables?: readonly string[];
  /** RPC names proved row-returning and STABLE/IMMUTABLE by SQL/catalog evidence and also listed in scope.read_only_post_rpcs. */
  safePostRpcs?: readonly string[];
  /** Also try a built-in list of common table names that the code does not mention. Off by default: it costs one request per name. */
  guessTables?: boolean;
  /** Optional restricted set for quick mode; defaults to COMMON_TABLES. */
  guessTableNames?: readonly string[];
  /** Most tables asked about because the server suggested them in an error. Default 10. */
  maxHintFollowups?: number;
  /** Most one-row requests spent per table on finding its size when the server does not count. Default 10. */
  maxCountProbes?: number;
  now?: () => number;
  /** Test seam: the random part of the control request's table name. */
  nonce?: () => string;
}

const IDENT = /^[A-Za-z_][A-Za-z0-9_]{0,62}$/;

// Names a stranger tries first. A table that exists and is open to the public key is found whether or not the app's own code
// mentions it; the code only names what the front end reads, and the dangerous table is often one it never touches.
export const COMMON_TABLES: readonly string[] = [
  "users", "profiles", "accounts", "customers", "clients", "contacts", "members", "employees", "patients", "students", "leads",
  "orders", "payments", "invoices", "subscriptions", "transactions", "bookings", "reservations", "appointments", "carts",
  "messages", "conversations", "comments", "notifications", "emails", "posts", "notes", "documents", "files", "uploads",
  "projects", "tasks", "teams", "organizations", "orgs", "user_roles", "roles", "permissions", "admins", "admin_users",
  "settings", "config", "api_keys", "tokens", "sessions", "secrets", "logs", "audit_logs", "addresses", "referrals",
];

/** `public.profiles` or `profiles` from a PostgREST hint, as a schema and a name. Null when it is not a plain identifier. */
export function splitSuggestion(s: string): { name: string; schema?: string } | null {
  const parts = s.split(".");
  if (parts.length > 2 || parts.some((x) => !IDENT.test(x))) return null;
  const name = parts[parts.length - 1]!;
  const schema = parts.length === 2 ? parts[0]! : undefined;
  return schema !== undefined && schema !== "public" ? { name, schema } : { name };
}
const FUNCTION_NAME = /^[A-Za-z0-9_-]{1,63}$/;
const MAX_API_PATHS = 40;
const SAFE_PATH = /^\/[A-Za-z0-9_\-./]{0,200}$/;

interface Planned {
  kind: ResourceKind;
  name: string;
  schema?: string;
}

/** A correlation id the ledger accepts: letters, digits and `. _ : -`, 64 at most. */
const corr = (index: number, kind: string, name: string, suffix = ""): string => `anon.${kind}${index}.${name.replace(/[^A-Za-z0-9_-]/g, "_").slice(0, 36)}${suffix}`;

const asAnswer = (g: Got): Answer => ({ status: g.status, headers: g.headers, body: g.body });

export async function runAnon(opts: AnonOptions): Promise<AnonReport> {
  const { guard, recorder, redactor, inventory, handoff } = opts;
  const now = opts.now ?? Date.now;
  const nonce = opts.nonce ?? ((): string => randomBytes(4).toString("hex"));
  const startedAt = now();
  const cap = Math.max(1, opts.maxRequests ?? Math.min(400, Math.floor(guard.stats().remaining * 0.6)));
  const sample = Math.min(3, Math.max(1, Math.floor(opts.sampleRows ?? 3)));
  const maxProbes = Math.max(0, Math.min(30, Math.floor(opts.maxCountProbes ?? 10)));
  const f = createFetcher({ guard, recorder, maxRequests: cap });
  const rawKeys = handoff.supabase.flatMap((p) => p.keys.map((k) => k.value));
  const rowValues = new Set<string>();
  const notTested: string[] = [...inventory.notTested];
  const projects: ProjectReport[] = [];
  let aborted: { code: string; message: string } | undefined;
  let complete = true;

  // --- what to ask for -----------------------------------------------------------------------------------------------
  const planned = plan(inventory, opts.extraTables ?? [], opts.endpoints === true, notTested);

  for (const p of handoff.supabase) {
    const host = safeHost(p.url);
    const project: ProjectReport = { ref: p.ref, host, keyControl: null, results: [] };
    projects.push(project);
    if (p.scope !== "in_scope") {
      project.stopped = "the declared scope does not cover this project";
      notTested.push(`Supabase project ${p.ref}: not in the declared scope, so nothing was sent to it.`);
      complete = false;
      continue;
    }
    if (aborted !== undefined) {
      project.stopped = "the run stopped before this project";
      continue;
    }
    try {
      await testProject(p, project);
    } catch (e) {
      if (!(e instanceof ReconAbort)) throw e;
      aborted = { code: e.code, message: e.message };
      complete = false;
      project.stopped = `the run stopped: ${e.code}`;
    }
  }

  // Resources that were planned and not reached (budget, abort) are listed rather than dropped.
  for (const project of projects) {
    const done = new Set(project.results.map((r) => `${r.kind}\u0000${r.schema ?? ""}\u0000${r.name}`));
    const rest = planned.filter((x) => !done.has(`${x.kind}\u0000${x.schema ?? ""}\u0000${x.name}`));
    if (rest.length > 0 && project.stopped === undefined) {
      complete = false;
      notTested.push(`${rest.length} resource(s) not reached in project ${project.ref} for want of request budget (cap ${cap}): ${rest.slice(0, 8).map((x) => x.name).join(", ")}${rest.length > 8 ? ", ..." : ""}.`);
    }
  }
  if (handoff.supabase.length === 0) {
    complete = false;
    notTested.push("No Supabase project was found by recon, so there was nothing to ask. Firebase and custom backends are not covered by this section.");
  }
  if (handoff.supabase.some((p) => p.scope === "in_scope") && projects.some((p) => p.keyControl?.status === "rejected")) complete = false;
  standingLimits(inventory, handoff, opts.endpoints === true, opts.guessTables, notTested);

  const all = projects.flatMap((p) => p.results);
  const readable = all.filter((r) => r.verdict === "READABLE");
  const sensitive = readable.filter((r) => r.sensitivity !== undefined && (r.sensitivity.level === "medium" || r.sensitivity.level === "high"));
  const highest = readable.reduce<SensitivityLevel>((acc, r) => maxLevel(acc, r.sensitivity?.level ?? "none"), "none");
  const head = opts.ledger?.head();
  const knownTables = new Set<string>();
  for (const r of inventory.resources) {
    if (r.kind === "table" || r.kind === "realtime_table") knownTables.add(`${r.schema ?? "public"}.${r.name}`);
  }
  for (const name of opts.extraTables ?? []) knownTables.add(`public.${name}`);
  const testedKnownTables = new Set<string>();
  for (const p of projects) {
    for (const r of p.results) {
      if (r.kind === "table" && r.source !== "guess" && r.source !== "server_hint") testedKnownTables.add(`${r.schema ?? "public"}.${r.name}`);
    }
  }
  const discoveredTables = knownTables.size;
  const testedDiscoveredTables = [...knownTables].filter((k) => testedKnownTables.has(k)).length;
  const unreachedDiscoveredTables = Math.max(0, discoveredTables - testedDiscoveredTables);
  const report: AnonReport = {
    schema: 1,
    tool: `stranger-test ${VERSION}`,
    startedAt: new Date(startedAt).toISOString(),
    finishedAt: new Date(now()).toISOString(),
    complete,
    ...(aborted !== undefined ? { aborted } : {}),
    requests: { attempted: f.spent, cap },
    ...(head !== undefined ? { ledgerHead: head } : {}),
    summary: {
      tested: all.filter((r) => r.outcome !== "not_reached").length,
      readable: readable.length,
      notReadable: all.filter((r) => r.verdict === "NOT_READABLE").length,
      inconclusive: all.filter((r) => r.verdict === "INCONCLUSIVE").length,
      readableSensitive: sensitive.length,
      highestLevel: highest,
    },
    projects,
    discoveryCoverage: {
      fromCode: inventory.resources.filter((r) => r.kind === "table" || r.kind === "realtime_table").length,
      fromExtraFlag: (opts.extraTables ?? []).length,
      fromServerHints: all.filter((r) => r.source === "server_hint").length,
      fromGuesses: projects.reduce((acc, p) => acc + (p.guessed?.tried ?? 0), 0),
      discoveredTables,
      testedDiscoveredTables,
      unreachedDiscoveredTables,
      discoveredCoveragePercent: discoveredTables === 0 ? null : Math.round((testedDiscoveredTables / discoveredTables) * 100),
      note: "Coverage denominator is the unique table names found in public code plus --table flags. It is not the deployed schema's table count. Guessed names and server hints are reported separately.",
    },
    notTested: [...new Set(notTested)],
  };
  return sanitizeReport(report, redactor, rawKeys, rowValues);

  // --- one project ---------------------------------------------------------------------------------------------------

  async function testProject(p: Handoff["supabase"][number], project: ProjectReport): Promise<void> {
    const origin = new URL(p.url).origin;
    const expired = new Set(
      inventory.backends.supabase
        .filter((s) => s.ref === p.ref)
        .flatMap((s) => s.publishableKeys.filter((k) => k.expired === true && k.fingerprint !== undefined).map((k) => k.fingerprint as string)),
    );
    // A key that has expired is tried last: it can only be rejected, but it is the key the page ships.
    const keys = [...p.keys].sort((a, b) => Number(expired.has(a.fingerprint)) - Number(expired.has(b.fingerprint))).slice(0, 2);
    if (keys.length === 0) {
      project.stopped = "recon found no publishable key for this project";
      notTested.push(`Supabase project ${p.ref}: no publishable key was found in the app, so no request was sent.`);
      return;
    }

    let usable: { value: string; format: "sb_publishable" | "jwt"; fingerprint: string } | null = null;
    for (const key of keys) {
      const control = await keyControl(origin, key);
      project.keyControl = control;
      if (control.status === "accepted") {
        usable = key;
        break;
      }
      if (control.status === "unknown") {
        // The server answered in a way that neither accepts nor rejects the key. Go on, but a bare 401 will not be read as a denial.
        usable = key;
        break;
      }
    }
    if (usable === null) {
      project.stopped = "the server rejected the publishable key";
      notTested.push(`Supabase project ${p.ref}: the server rejected the publishable key the app ships, so nothing was read. Check that the key in the deployed app is current.`);
      return;
    }
    const keyMode: KeyMode = usable.format === "jwt" ? "apikey+bearer" : "apikey";

    let index = 0;
    const hints = new Map<string, { name: string; schema?: string }>();
    const noteHint = (r: ResourceResult): void => {
      if (r.serverSuggestion === undefined) return;
      const h = splitSuggestion(r.serverSuggestion);
      if (h !== null) hints.set(`${h.schema ?? ""}\u0000${h.name}`, h);
    };
    const asked = (name: string, schema?: string): boolean => planned.some((x) => x.kind === "table" && x.name === name && (x.schema ?? "") === (schema ?? "")) || project.results.some((r) => r.kind === "table" && r.name === name && (r.schema ?? "") === (schema ?? ""));

    for (const item of planned) {
      if (f.remaining() <= 0) return;
      index++;
      const target = item.kind === "api_path" ? new URL(inventory.target.url).origin : origin;
      const result = await probe(item, index, origin, target, usable.value, keyMode);
      project.results.push(result);
      noteHint(result);
      if (item.kind === "table" && (item.schema === undefined || item.schema === "public") && hasPgGraphqlRoute(inventory) && f.remaining() > 0) {
        index++;
        const gql = await probeGraphql(item, index, origin, usable.value, keyMode);
        project.results.push(gql);
      }
    }

    // Common table names the code never mentions. A name the server says does not exist is counted, not listed.
    if (opts.guessTables === true) {
      let tried = 0;
      let notFound = 0;
      let stoppedEarly: string | undefined;
      for (const name of opts.guessTableNames ?? COMMON_TABLES) {
        if (asked(name)) continue;
        if (f.remaining() <= 0) {
          stoppedEarly = "request budget";
          break;
        }
        index++;
        const r = await probe({ kind: "table", name }, index, origin, origin, usable.value, keyMode);
        tried++;
        noteHint(r);
        if (r.verdict === "NOT_READABLE" && r.outcome === "not_found") {
          notFound++;
          continue;
        }
        project.results.push({ ...r, source: "guess" });
        if (r.outcome === "rate_limited" || r.outcome === "key_rejected") {
          stoppedEarly = r.outcome;
          break;
        }
      }
      project.guessed = { tried, notFound, ...(stoppedEarly !== undefined ? { stoppedEarly } : {}) };
    }

    // Names the server itself handed out. A stranger who mistypes a table gets "Perhaps you meant ..." and a real name.
    const maxHints = Math.max(0, Math.min(30, Math.floor(opts.maxHintFollowups ?? 10)));
    let followed = 0;
    for (const h of hints.values()) {
      if (followed >= maxHints || f.remaining() <= 0) break;
      if (asked(h.name, h.schema)) continue;
      index++;
      followed++;
      const r = await probe({ kind: "table", name: h.name, ...(h.schema !== undefined ? { schema: h.schema } : {}) }, index, origin, origin, usable.value, keyMode);
      project.results.push({ ...r, source: "server_hint" });
    }
  }

  async function keyControl(origin: string, key: { value: string; format: "sb_publishable" | "jwt"; fingerprint: string }): Promise<KeyControl> {
    const name = `st_probe_${nonce()}`;
    const step = `anon.control.${key.fingerprint.slice(0, 8)}`;
    const spec: RequestSpec = { url: `${origin}/rest/v1/${name}?select=*&limit=1`, keyMode: key.format === "jwt" ? "apikey+bearer" : "apikey", extra: {} };
    const out = await f.get(spec.url, step, { headers: headersFor(spec, key.value) });
    const base = { fingerprint: key.fingerprint, format: key.format, correlationId: step };
    if (!out.ok) return { ...base, status: "unknown", httpStatus: null };
    return { ...base, status: classifyControl(asAnswer(out.got)), httpStatus: out.got.status };
  }

  async function probe(item: Planned, index: number, origin: string, target: string, key: string, keyMode: KeyMode): Promise<ResourceResult> {
    const ids: string[] = [];
    const kind = item.kind;
    let spec: RequestSpec;
    let classify: (a: Answer) => Classified;
    const profile: Record<string, string> = item.schema !== undefined && item.schema !== "public" ? { "Accept-Profile": item.schema } : {};
    if (kind === "table") {
      // One row discovers columns and becomes part of the final sample. A second bounded
      // request prefers newest rows or a random offset; the combined sensitivity window stays <= sample.
      spec = { url: `${origin}/rest/v1/${encodeURIComponent(item.name)}?select=*&limit=1`, keyMode, extra: { Prefer: "count=estimated", ...profile } };
      classify = (a) => classifyRead("table", a);
    } else if (kind === "rpc") {
      const approvedPost = (item.schema === undefined || item.schema === "public") && (opts.safePostRpcs ?? []).some((name) => name.toLowerCase() === item.name.toLowerCase());
      spec = {
        url: `${origin}/rest/v1/rpc/${encodeURIComponent(item.name)}?limit=${sample}`,
        keyMode,
        ...(approvedPost ? { method: "POST" as const, body: "{}" } : {}),
        extra: { ...profile, ...(approvedPost ? { "content-type": "application/json", "Accept-Profile": "public", "Content-Profile": "public" } : {}) },
      };
      classify = (a) => classifyRead("rpc", a);
    } else if (kind === "edge_function") {
      spec = { url: `${origin}/functions/v1/${encodeURIComponent(item.name)}`, keyMode, extra: {} };
      classify = classifyEndpoint;
    } else {
      spec = { url: `${target}${item.name}`, keyMode: "none", extra: {} };
      classify = classifyEndpoint;
    }
    const step = corr(index, kind === "table" ? "t" : kind === "rpc" ? "r" : kind === "edge_function" ? "e" : "p", item.name);
    ids.push(step);
    const base = {
      kind,
      name: item.name,
      ...(item.schema !== undefined ? { schema: item.schema } : {}),
      target: kind === "api_path" ? target : new URL(origin).hostname.split(".")[0] ?? origin,
      method: spec.method ?? "GET",
      transport: "postgrest" as const,
    };

    const out = await f.request(spec.url, step, {
      method: spec.method ?? "GET",
      headers: headersFor(spec, key),
      ...(spec.body !== undefined ? { body: spec.body } : {}),
    });
    if (!out.ok) {
      return {
        ...base,
        verdict: "INCONCLUSIVE",
        outcome: "failed",
        httpStatus: null,
        returned: null,
        caveat: `The request was not completed (${out.why}).`,
        correlationIds: ids,
      };
    }
    const cls = classify(asAnswer(out.got));
    const noun = kind === "table" ? "row" : "item";
    let count: CountEstimate | undefined;
    let sensitivity: ResourceResult["sensitivity"];
    let columns: string[] | undefined;
    if (cls.verdict === "READABLE" && cls.data !== undefined) {
      collectValues(cls.data, rowValues);
      columns = columnsOf(cls.data);
      let sampleData: unknown = Array.isArray(cls.data) ? cls.data.slice(0, sample) : cls.data;
      // Classify one bounded window only. Prefer newest rows when a timestamp exists; otherwise sample a random offset.
      // The first response supplies column names and a count estimate. It is never unioned with the second window.
      const orderCol = kind === "table" ? columns.find((c) => /^(?:created_at|updated_at|inserted_at|createdat|timestamp|date)$/i.test(c) && IDENT.test(c)) : undefined;
      const sampleLimit = Math.max(0, sample - 1);
      const initialTotal = parseContentRange(out.got.headers["content-range"])?.total;
      if (kind === "table" && sampleLimit > 0 && f.remaining() > 0 && (initialTotal === null || initialTotal === undefined || initialTotal > 1)) {
        const resampleUrl = new URL(spec.url);
        if (orderCol !== undefined) {
          resampleUrl.searchParams.set("order", `${orderCol}.desc`);
        } else {
          // Uniformly choose among valid offsets when count is available. Without it, use a bounded random offset.
          const maxOffset = initialTotal !== null && initialTotal !== undefined
            ? Math.max(0, Math.min(initialTotal - sampleLimit, 1_000_000))
            : 100;
          resampleUrl.searchParams.set("offset", String(maxOffset === 0 ? 0 : randomInt(0, maxOffset + 1)));
        }
        resampleUrl.searchParams.set("limit", String(sampleLimit));
        const resampleStep = `${step}.sample`;
        ids.push(resampleStep);
        const resampleOut = await f.get(resampleUrl.toString().replace(/%2A/g, "*"), resampleStep, { headers: headersFor({ ...spec, method: "GET", body: undefined, extra: profile }, key) });
        if (resampleOut.ok && (resampleOut.got.status === 200 || resampleOut.got.status === 206)) {
          try {
            const parsedSample: unknown = JSON.parse(resampleOut.got.body);
            if (Array.isArray(parsedSample) && parsedSample.length > 0) {
              const window = [...(Array.isArray(cls.data) ? cls.data.slice(0, 1) : []), ...parsedSample.slice(0, sampleLimit)];
              const unique = window.filter((row, i) => window.findIndex((candidate) => JSON.stringify(candidate) === JSON.stringify(row)) === i);
              collectValues(parsedSample.slice(0, sampleLimit), rowValues);
              sampleData = unique.slice(0, sample);
            }
          } catch { /* keep the initial bounded window */ }
        }
      }
      sensitivity = classifySensitivity(sampleData, item.name);
      if (kind === "table") count = await countRows(spec, out.got, cls.returned ?? 0, columns, key, step, ids, 1);
    }
    const reproduction = buildReproduction(spec, { verdict: cls.verdict, outcome: cls.outcome, httpStatus: out.got.status, returned: cls.returned, count, code: cls.code, noun });
    return {
      ...base,
      verdict: cls.verdict,
      outcome: cls.outcome,
      ...(cls.code !== undefined ? { code: cls.code } : {}),
      httpStatus: out.got.status,
      returned: cls.returned,
      ...(count !== undefined ? { count } : {}),
      ...(columns !== undefined && columns.length > 0 ? { columns } : {}),
      ...(sensitivity !== undefined ? { sensitivity } : {}),
      ...(cls.suggestion !== undefined ? { serverSuggestion: cls.suggestion } : {}),
      ...(cls.caveat !== undefined ? { caveat: cls.caveat } : {}),
      correlationIds: ids,
      reproduction,
    };
  }

  async function probeGraphql(item: Planned, index: number, origin: string, key: string, keyMode: KeyMode): Promise<ResourceResult> {
    const step = corr(index, "g", item.name);
    const body = JSON.stringify({ query: `query { ${item.name}Collection(first: ${sample}) { edges { node { __typename } } } }` });
    const spec: RequestSpec = {
      url: `${origin}/graphql/v1`,
      keyMode,
      method: "POST",
      body,
      extra: { "content-type": "application/json" },
    };
    const base = { kind: "table" as const, name: item.name, target: new URL(origin).hostname.split(".")[0] ?? origin, method: "POST" as const, transport: "graphql" as const };
    const out = await f.request(spec.url, step, { method: "POST", headers: headersFor(spec, key), body });
    if (!out.ok) {
      return { ...base, verdict: "INCONCLUSIVE", outcome: "failed", httpStatus: null, returned: null, caveat: `GraphQL POST did not complete (${out.why}).`, correlationIds: [step] };
    }
    let parsed: unknown;
    try { parsed = JSON.parse(out.got.body); } catch {
      return { ...base, verdict: "INCONCLUSIVE", outcome: "not_json", httpStatus: out.got.status, returned: null, caveat: "GraphQL answered with a non-JSON body.", correlationIds: [step] };
    }
    const root = parsed as Record<string, unknown>;
    const data = typeof root === "object" && root !== null && typeof root["data"] === "object" && root["data"] !== null ? root["data"] as Record<string, unknown> : undefined;
    const collection = data?.[`${item.name}Collection`];
    const edges = typeof collection === "object" && collection !== null && Array.isArray((collection as Record<string, unknown>)["edges"])
      ? (collection as Record<string, unknown>)["edges"] as unknown[] : undefined;
    if (out.got.status >= 200 && out.got.status < 300 && edges !== undefined) {
      const returned = Math.min(sample, edges.length);
      const readable = returned > 0;
      return {
        ...base,
        verdict: readable ? "READABLE" : "NOT_READABLE",
        outcome: readable ? "rows" : "empty",
        httpStatus: out.got.status,
        returned,
        columns: ["__typename"],
        caveat: "GraphQL POST row reachability was tested with __typename only. No row values or sensitive columns were requested, so this does not grade column-level PII exposure.",
        correlationIds: [step],
        reproduction: buildReproduction(spec, { verdict: readable ? "READABLE" : "NOT_READABLE", outcome: readable ? "rows" : "empty", httpStatus: out.got.status, returned, noun: "row" }),
      };
    }
    const errors = Array.isArray(root["errors"]) ? root["errors"] : [];
    return {
      ...base,
      verdict: "INCONCLUSIVE",
      outcome: out.got.status === 401 || out.got.status === 403 ? "unauthorized" : "unexpected_shape",
      httpStatus: out.got.status,
      returned: null,
      caveat: errors.length > 0 ? `GraphQL returned ${errors.length} error(s); the response did not prove row visibility.` : "GraphQL response did not contain the expected collection edge shape.",
      correlationIds: [step],
      reproduction: buildReproduction(spec, { verdict: "INCONCLUSIVE", outcome: out.got.status === 401 || out.got.status === 403 ? "unauthorized" : "unexpected_shape", httpStatus: out.got.status, returned: null, noun: "row" }),
    };
  }

  /**
   * How many rows a stranger could read. First choice is the Content-Range total that `Prefer: count=estimated` asks for
   * (exact up to the server's max-rows, a planner estimate beyond it, so the database never counts a huge table).
   * If the server ignored the header, page one row at a time, doubling and then halving, within `maxCountProbes` requests.
   */
  async function countRows(spec: RequestSpec, got: Got, returned: number, columns: string[], key: string, step: string, ids: string[], requestedLimit: number): Promise<CountEstimate | undefined> {
    const range = parseContentRange(got.headers["content-range"]);
    if (range?.total !== null && range?.total !== undefined) return { value: Math.max(range.total, returned), basis: "header", lowerBound: false };
    if (returned < requestedLimit) return { value: returned, basis: "sample", lowerBound: false };
    if (maxProbes === 0) return { value: returned, basis: "pagination", lowerBound: true };

    const column = columns.find((c) => IDENT.test(c)) ?? "*";
    const url = new URL(spec.url);
    const exists = async (offset: number, n: number): Promise<boolean | null> => {
      if (f.remaining() <= 0) return null;
      url.searchParams.set("select", column);
      url.searchParams.set("limit", "1");
      url.searchParams.set("offset", String(offset));
      const id = `${step}.c${n}`;
      ids.push(id);
      const extra = { ...spec.extra };
      delete (extra as Record<string, string>)["Prefer"];
      const o = await f.get(url.toString().replace(/%2A/g, "*"), id, { headers: headersFor({ ...spec, extra }, key) });
      if (!o.ok || (o.got.status !== 200 && o.got.status !== 206)) return null;
      try {
        const body: unknown = JSON.parse(o.got.body);
        return Array.isArray(body) && body.length > 0;
      } catch {
        return null;
      }
    };

    let lo = returned; // rows 0..lo-1 exist
    let hi = Number.POSITIVE_INFINITY; // row `hi` does not exist
    let probes = 0;
    while (lo < hi && probes < maxProbes) {
      const at = hi === Number.POSITIVE_INFINITY ? lo * 2 - 1 : Math.floor((lo + hi) / 2);
      probes++;
      const yes = await exists(at, probes);
      if (yes === null) break;
      if (yes) lo = at + 1;
      else hi = at;
    }
    return { value: lo, basis: "pagination", lowerBound: lo < hi };
  }
}

function hasPgGraphqlRoute(inv: Inventory): boolean {
  return inv.routes.graphql.some((g) => {
    if (g.status !== "answers" && g.status !== "present") return false;
    try { return new URL(g.path, inv.target.url).pathname === "/graphql/v1"; } catch { return false; }
  });
}

function safeHost(url: string): string {
  try {
    return new URL(url).hostname;
  } catch {
    return "";
  }
}

/** Which resources to ask about, most likely real tables first. */
function plan(inv: Inventory, extra: readonly string[], endpoints: boolean, notTested: string[]): Planned[] {
  const tables = new Map<string, { name: string; schema?: string; score: number }>();
  const rpcs = new Map<string, Planned>();
  const edge = new Map<string, Planned>();
  const invalid: string[] = [];
  for (const r of inv.resources) {
    if (r.kind === "table" || r.kind === "realtime_table") {
      if (!IDENT.test(r.name)) {
        invalid.push(r.name);
        continue;
      }
      const key = `${r.schema ?? ""}\u0000${r.name}`;
      // Names reached only through an embed (`select("a, b(*)")`) may be relationships, not tables.
      const score = r.mentions + (r.ops.includes("select") ? 1000 : 0) + (r.via.every((v) => v === "embed") ? -500 : 0);
      const had = tables.get(key);
      tables.set(key, { name: r.name, ...(r.schema !== undefined ? { schema: r.schema } : {}), score: Math.max(had?.score ?? -Infinity, score) });
    } else if (r.kind === "rpc") {
      if (!IDENT.test(r.name)) invalid.push(r.name);
      else rpcs.set(`${r.schema ?? ""}\u0000${r.name}`, { kind: "rpc", name: r.name, ...(r.schema !== undefined ? { schema: r.schema } : {}) });
    } else if (r.kind === "edge_function") {
      if (endpoints && FUNCTION_NAME.test(r.name)) edge.set(r.name, { kind: "edge_function", name: r.name });
    }
  }
  for (const name of extra) {
    if (!IDENT.test(name)) invalid.push(name);
    else if (![...tables.values()].some((t) => t.name === name && t.schema === undefined)) tables.set(`\u0000${name}`, { name, score: 2000 });
  }
  if (invalid.length > 0) notTested.push(`${invalid.length} name(s) are not plain table or function identifiers and were not requested: ${invalid.slice(0, 6).join(", ")}${invalid.length > 6 ? ", ..." : ""}.`);

  const out: Planned[] = [...tables.values()]
    .sort((a, b) => b.score - a.score || a.name.localeCompare(b.name))
    .map((t) => ({ kind: "table" as const, name: t.name, ...(t.schema !== undefined ? { schema: t.schema } : {}) }));
  out.push(...[...rpcs.values()].sort((a, b) => a.name.localeCompare(b.name)));
  if (endpoints) {
    out.push(...[...edge.values()].sort((a, b) => a.name.localeCompare(b.name)));
    let dynamic = 0;
    const paths = inv.routes.apiPaths
      .map((p) => p.path)
      .filter((p) => {
        if (SAFE_PATH.test(p)) return true;
        dynamic++;
        return false;
      })
      .slice(0, MAX_API_PATHS);
    for (const path of paths) out.push({ kind: "api_path", name: path });
    if (dynamic > 0) notTested.push(`${dynamic} API path(s) with parameters or unusual characters were not requested.`);
  }
  return out;
}

/** What this section never does, so the report says so even when nothing else is missing. */
function standingLimits(inv: Inventory, h: Handoff, endpoints: boolean, guess: boolean | undefined, notTested: string[]): void {
  const n = (k: string): number => inv.resources.filter((r) => r.kind === k).length;
  if (n("bucket") > 0) notTested.push(`${n("bucket")} storage bucket name(s) are for the storage section.`);
  if (n("firestore_collection") > 0 || n("firebase_storage_path") > 0 || h.firebase.length > 0) notTested.push("Firebase (Firestore, Realtime Database, Storage) is not covered by this section.");
  if (!endpoints && (n("edge_function") > 0 || inv.routes.apiPaths.length > 0)) {
    notTested.push(`${n("edge_function")} Edge Function(s) and ${inv.routes.apiPaths.length} API path(s) were not called: a GET to an application route can have side effects. Run with --endpoints to include them.`);
  }
  if (!hasPgGraphqlRoute(inv) && inv.routes.graphql.some((g) => g.status !== "not_found")) {
    notTested.push("A GraphQL route was discovered, but it was not the supported Supabase pg_graphql endpoint /graphql/v1; no POST was sent.");
  }
  if (inv.routes.serverActions.length > 0) {
    notTested.push("Next.js Server Actions remain untested. Their POST payloads and server-side effects cannot be established safely from client bundles; static server-source analysis is the supported evidence path.");
  }
  if (guess !== true) notTested.push("Only tables the code names (or --table gives) were asked about. A table the code never mentions is not found unless the server suggested it in an error; --guess-tables also tries common names.");
  notTested.push("A table that answers 200 with no rows may be empty or may be protected by row level security; a stranger cannot tell which. Sensitivity grading uses one sample window of at most three rows. For known tables, the discoveryCoverage fields report how many were actually reached.");
}
