import { createHmac, timingSafeEqual } from "node:crypto";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type pg from "pg";

// STAND-IN, NOT POSTGREST. The PostgREST binary could not be obtained where these tests were written (its release
// downloads are blocked, and no package registry reachable from there carries it). This file speaks the part of
// PostgREST's HTTP interface that Phase 4 uses (GET and HEAD of /rest/v1/<table> and /rest/v1/rpc/<function>) over the real
// PostgreSQL cluster of pg-lab.ts.
//
// What is real: every answer about who may read what. The query runs in a READ ONLY transaction as the role the key
// maps to (`SET LOCAL ROLE`), exactly how PostgREST runs a GET, so row level security, grants, views and functions decide.
// What is this file's own: the HTTP envelope. Status codes, `Content-Range`, the JSON error shape and the error codes
// follow the PostgREST documentation (Errors; Pagination and Count; Schemas; Functions). The gateway in front of it (the
// API-key check and its 401 messages) follows how Supabase's gateway answers. If the real thing differs from the
// documentation, these tests cannot know. tests/live/ (run with real credentials) is where that gets settled.

export interface LoggedRequest {
  method: string;
  path: string;
  headers: Record<string, string>;
}

export interface StandInOptions {
  pool: pg.Pool;
  /** HS256 secret the project's JWTs are signed with. */
  jwtSecret: string;
  /** Exposed schemas. The first is the default. */
  schemas: string[];
  /** `Prefer: count=` values the server honors. PostgREST enables only `exact` unless configured otherwise. */
  countModes?: ("exact" | "planned" | "estimated")[];
  /** The threshold `count=estimated` uses; PostgREST's db-max-rows, 1000 on Supabase. */
  maxRows?: number;
  /** Keys the gateway accepts as `apikey`. A legacy JWT key is validated and passed on; an opaque publishable key is swapped for the role it names. */
  validKeys: string[];
  /** Opaque publishable keys and the role each stands for. */
  opaqueKeys?: Record<string, string>;
}

export interface StandIn {
  port: number;
  requests: LoggedRequest[];
  close(): Promise<void>;
}

const b64u = (b: Buffer | string): string => Buffer.from(b).toString("base64url");

export function mintJwt(secret: string, claims: Record<string, unknown>): string {
  const h = b64u(JSON.stringify({ alg: "HS256", typ: "JWT" }));
  const p = b64u(JSON.stringify(claims));
  return `${h}.${p}.${createHmac("sha256", secret).update(`${h}.${p}`).digest("base64url")}`;
}

function verifyJwt(secret: string, token: string, nowSec: number): { ok: true; claims: Record<string, unknown> } | { ok: false; code: "PGRST301" | "PGRST303"; message: string } {
  const parts = token.split(".");
  if (parts.length !== 3) return { ok: false, code: "PGRST301", message: "Expected 3 parts in JWT; got " + parts.length };
  const want = createHmac("sha256", secret).update(`${parts[0]}.${parts[1]}`).digest();
  const got = Buffer.from(parts[2]!, "base64url");
  if (got.length !== want.length || !timingSafeEqual(got, want)) return { ok: false, code: "PGRST301", message: "JWSError JWSInvalidSignature" };
  const claims = JSON.parse(Buffer.from(parts[1]!, "base64url").toString("utf8")) as Record<string, unknown>;
  if (typeof claims["exp"] === "number" && claims["exp"] <= nowSec) return { ok: false, code: "PGRST303", message: "JWT expired" };
  return { ok: true, claims };
}

const q = (id: string): string => `"${id.replace(/"/g, '""')}"`;
const IDENT = /^[A-Za-z_][A-Za-z0-9_]{0,62}$/;

interface Reply {
  status: number;
  body: string;
  headers?: Record<string, string>;
}

const json = (status: number, v: unknown, headers: Record<string, string> = {}): Reply => ({ status, body: JSON.stringify(v), headers });

function statusFor(code: string, role: string): number {
  if (code === "42501") return role === "anon" ? 401 : 403;
  if (code === "42P01" || code === "42883") return 404;
  if (code.startsWith("08")) return 503;
  if (code.startsWith("P0") || code.startsWith("XX") || code === "42P17") return 500;
  return 400;
}

export async function startStandIn(o: StandInOptions): Promise<StandIn> {
  const requests: LoggedRequest[] = [];
  const countModes = o.countModes ?? ["exact", "planned", "estimated"];
  const maxRows = o.maxRows ?? 1000;

  async function inRole<T>(role: string, claims: Record<string, unknown>, fn: (c: pg.PoolClient) => Promise<T>): Promise<T> {
    const c = await o.pool.connect();
    try {
      await c.query("begin read only");
      await c.query(`set local role ${q(role)}`);
      await c.query("select set_config('request.jwt.claims', $1, true)", [JSON.stringify(claims)]);
      return await fn(c);
    } finally {
      await c.query("rollback").catch(() => undefined);
      c.release();
    }
  }

  async function table(role: string, claims: Record<string, unknown>, schema: string, name: string, url: URL, prefer: string, head: boolean): Promise<Reply> {
    const found = await o.pool.query("select 1 from pg_class c join pg_namespace n on n.oid = c.relnamespace where n.nspname = $1 and c.relname = $2 and c.relkind in ('r','v','m','p','f')", [schema, name]);
    if (found.rowCount === 0) {
      return json(404, { code: "PGRST205", details: null, hint: null, message: `Could not find the table '${schema}.${name}' in the schema cache` });
    }
    const select = url.searchParams.get("select") ?? "*";
    let cols = "*";
    if (select !== "*") {
      const parts = select.split(",");
      if (!parts.every((p) => IDENT.test(p))) return json(400, { code: "PGRST100", details: "unsupported select in this stand-in", hint: null, message: "failed to parse select parameter" });
      cols = parts.map(q).join(", ");
    }
    const limit = url.searchParams.has("limit") ? Number(url.searchParams.get("limit")) : null;
    const offset = Number(url.searchParams.get("offset") ?? "0");
    if ((limit !== null && !Number.isInteger(limit)) || !Number.isInteger(offset) || offset < 0) return json(400, { code: "PGRST100", details: null, hint: null, message: "bad limit or offset" });
    const rel = `${q(schema)}.${q(name)}`;
    const mode = /(?:^|,)\s*count=(exact|planned|estimated)/.exec(prefer)?.[1] as "exact" | "planned" | "estimated" | undefined;
    const honored = mode !== undefined && countModes.includes(mode) ? mode : undefined;

    return inRole(role, claims, async (c) => {
      const rows = head ? "[]" : ((await c.query(`select coalesce(json_agg(_t), '[]'::json)::text as j from (select ${cols} from ${rel} offset ${offset} ${limit !== null ? `limit ${limit}` : ""}) _t`)).rows[0] as { j: string }).j;
      const returned = head ? 0 : (JSON.parse(rows) as unknown[]).length;
      let total: number | null = null;
      const planned = async (): Promise<number> => {
        const plan = (await c.query(`explain (format json) select 1 from ${rel}`)).rows[0] as Record<string, Array<{ Plan: { "Plan Rows": number } }>>;
        return Math.round(Object.values(plan)[0]![0]!.Plan["Plan Rows"]);
      };
      if (honored === "exact") total = ((await c.query(`select count(*)::int as n from ${rel}`)).rows[0] as { n: number }).n;
      else if (honored === "planned") total = await planned();
      else if (honored === "estimated") {
        const n = ((await c.query(`select count(*)::int as n from (select 1 from ${rel} limit ${maxRows + 1}) _x`)).rows[0] as { n: number }).n;
        total = n <= maxRows ? n : await planned();
      }
      const range = returned > 0 ? `${offset}-${offset + returned - 1}/${total ?? "*"}` : `*/${total ?? "*"}`;
      const partial = total !== null && offset + returned < total;
      return { status: partial ? 206 : 200, body: rows, headers: { "content-range": range, "range-unit": "items" } };
    });
  }

  async function rpc(role: string, claims: Record<string, unknown>, schema: string, name: string): Promise<Reply> {
    const procs = (
      await o.pool.query(
        `select p.proname, pg_get_function_arguments(p.oid) as args, p.pronargs, p.pronargdefaults, p.proretset, t.typtype
           from pg_proc p join pg_namespace n on n.oid = p.pronamespace join pg_type t on t.oid = p.prorettype
          where n.nspname = $1 and p.proname = $2`,
        [schema, name],
      )
    ).rows as { proname: string; args: string; pronargs: number; pronargdefaults: number; proretset: boolean; typtype: string }[];
    const callable = procs.find((p) => p.pronargs - p.pronargdefaults === 0);
    if (callable === undefined) {
      const hint = procs.length > 0 ? `Perhaps you meant to call the function ${schema}.${name}(${procs[0]!.args.replace(/\s+\w+(?=,|$)/g, "").replace(/(\w+) \w+/g, "$1")})` : null;
      return json(404, { code: "PGRST202", details: `Searched for the function ${schema}.${name} without parameters, but no matches were found in the schema cache.`, hint, message: `Could not find the function ${schema}.${name} without parameters in the schema cache` });
    }
    const rel = `${q(schema)}.${q(name)}()`;
    return inRole(role, claims, async (c) => {
      const sql = callable.proretset || callable.typtype === "c" ? `select coalesce(json_agg(_t), '[]'::json)::text as j from (select * from ${rel}) _t` : `select coalesce(to_json(${rel})::text, 'null') as j`;
      const j = ((await c.query(sql)).rows[0] as { j: string }).j;
      return { status: j === "null" && !callable.proretset ? 204 : 200, body: j === "null" && !callable.proretset ? "" : j };
    });
  }

  async function handle(req: IncomingMessage): Promise<Reply> {
    const url = new URL(req.url ?? "/", "http://stand-in.invalid");
    const headers: Record<string, string> = {};
    for (const [k, v] of Object.entries(req.headers)) if (typeof v === "string") headers[k] = v;
    requests.push({ method: req.method ?? "?", path: url.pathname + url.search, headers });
    if (!url.pathname.startsWith("/rest/v1/")) return json(404, { message: "no Route matched with those values" });

    // The gateway: a request without a known key never reaches PostgREST.
    const key = headers["apikey"] ?? url.searchParams.get("apikey");
    if (key === undefined || key === null) return json(401, { message: "No API key found in request", hint: "No `apikey` request header or url param was found." });
    if (!o.validKeys.includes(key)) return json(401, { message: "Invalid API key", hint: "Double check your Supabase `anon` or `service_role` API key." });

    let role: string;
    let claims: Record<string, unknown>;
    const opaque = o.opaqueKeys?.[key];
    if (opaque !== undefined) {
      role = opaque;
      claims = { role: opaque };
    } else {
      const bearer = (headers["authorization"] ?? `Bearer ${key}`).replace(/^Bearer /i, "");
      const v = verifyJwt(o.jwtSecret, bearer, Math.floor(Date.now() / 1000));
      if (!v.ok) return json(401, { code: v.code, details: null, hint: null, message: v.message });
      claims = v.claims;
      role = typeof claims["role"] === "string" ? claims["role"] : "anon";
    }

    if (req.method !== "GET" && req.method !== "HEAD") return json(405, { message: "stand-in: only GET and HEAD are implemented" });
    const head = req.method === "HEAD";
    const schema = headers["accept-profile"] ?? o.schemas[0]!;
    if (!o.schemas.includes(schema)) return json(406, { code: "PGRST106", details: null, hint: null, message: `The schema must be one of the following: ${o.schemas.join(", ")}` });

    const rest = url.pathname.slice("/rest/v1/".length);
    try {
      if (rest.startsWith("rpc/")) {
        const fn = decodeURIComponent(rest.slice(4));
        return IDENT.test(fn) ? await rpc(role, claims, schema, fn) : json(404, { code: "PGRST202", details: null, hint: null, message: "no such function" });
      }
      const name = decodeURIComponent(rest);
      if (!IDENT.test(name)) return json(404, { code: "PGRST205", details: null, hint: null, message: `Could not find the table '${schema}.${name}' in the schema cache` });
      return await table(role, claims, schema, name, url, headers["prefer"] ?? "", head);
    } catch (e) {
      const err = e as { code?: string; message: string; detail?: string; hint?: string };
      const code = err.code ?? "XX000";
      return json(statusFor(code, role), { code, details: err.detail ?? null, hint: err.hint ?? null, message: err.message });
    }
  }

  const server: Server = createServer((req: IncomingMessage, res: ServerResponse) => {
    handle(req).then(
      (r) => {
        res.writeHead(r.status, { "content-type": "application/json; charset=utf-8", ...(r.headers ?? {}) });
        res.end(req.method === "HEAD" ? undefined : r.body);
      },
      (e: unknown) => {
        res.writeHead(500, { "content-type": "application/json" });
        res.end(JSON.stringify({ message: `stand-in failure: ${(e as Error).message}` }));
      },
    );
  });
  await new Promise<void>((ok) => server.listen(0, "127.0.0.1", ok));
  const port = (server.address() as { port: number }).port;
  return {
    port,
    requests,
    close: () => new Promise<void>((ok) => server.close(() => ok())),
  };
}

/** A `fetch` that sends https://<host>/... to the local server registered for that host. Anything else is refused. */
export function routeTransport(routes: Record<string, string>): typeof fetch {
  return (async (input: Parameters<typeof fetch>[0], init?: Parameters<typeof fetch>[1]) => {
    const u = new URL(typeof input === "string" ? input : input instanceof URL ? input.href : input.url);
    const base = routes[u.hostname];
    if (base === undefined) throw new TypeError(`routeTransport: no local server for host ${u.hostname}`);
    return fetch(base + u.pathname + u.search, init);
  }) as typeof fetch;
}
