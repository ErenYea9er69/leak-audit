import { execFileSync, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { chmodSync, existsSync, mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import pg from "pg";

// A real PostgreSQL cluster for the Phase 4 tests, laid out the way Supabase lays one out (anon / authenticated /
// service_role, default privileges on public), holding real public datasets. Row level security, grants, views and
// functions are real: what a request as `anon` can read is decided by PostgreSQL, not by this file.
//
// This file does not mock anything. The REST layer that sits in front of it in the tests is a separate, labelled
// stand-in (pgrst-standin.ts), because the PostgREST binary could not be obtained where these tests were written.

const HERE = dirname(fileURLToPath(import.meta.url));
// Compiled to dist/test/helpers; the datasets stay in the source tree.
export const DATA_DIR = ((): string => {
  for (const up of ["../../test/real/data", "../../../test/real/data", "../real/data"]) {
    const p = resolve(HERE, up);
    if (existsSync(join(p, "SHA256SUMS"))) return p;
  }
  return resolve(HERE, "../../../test/real/data");
})();

export interface PgLab {
  port: number;
  sockDir: string;
  pool: pg.Pool;
  /** Runs psql as the superuser. */
  psql(args: string[], input?: string): string;
  stop(): Promise<void>;
}

function pgBinDir(): string | null {
  if (process.env["PG_BIN"] !== undefined && existsSync(join(process.env["PG_BIN"], "initdb"))) return process.env["PG_BIN"];
  const r = spawnSync("pg_config", ["--bindir"], { encoding: "utf8" });
  if (r.status === 0 && existsSync(join(r.stdout.trim(), "initdb"))) return r.stdout.trim();
  try {
    const versions = readdirSync("/usr/lib/postgresql").sort((a, b) => Number(b) - Number(a));
    for (const v of versions) if (existsSync(`/usr/lib/postgresql/${v}/bin/initdb`)) return `/usr/lib/postgresql/${v}/bin`;
  } catch {
    /* no packaged PostgreSQL */
  }
  return null;
}

/** The server must not run as root. Where this process is root, the server is started as the `postgres` user. */
const asServerUser = (cmd: string, args: string[]): [string, string[]] => (process.getuid?.() === 0 ? ["runuser", ["-u", "postgres", "--", cmd, ...args]] : [cmd, args]) as [string, string[]];

export function verifyDatasetHashes(): string[] {
  const problems: string[] = [];
  for (const line of readFileSync(join(DATA_DIR, "SHA256SUMS"), "utf8").split("\n")) {
    const m = /^([0-9a-f]{64})\s+(\S+)$/.exec(line.trim());
    if (m === null || m[2]!.startsWith("upstream/")) continue;
    const got = createHash("sha256").update(readFileSync(join(DATA_DIR, m[2]!))).digest("hex");
    if (got !== m[1]) problems.push(`${m[2]} does not match its pinned hash`);
  }
  return problems;
}

/** Starts a cluster, or returns why it could not. */
export async function startPgLab(): Promise<PgLab | { skip: string }> {
  const bin = pgBinDir();
  if (bin === null) return { skip: "no PostgreSQL server binaries found (set PG_BIN to a directory holding initdb, pg_ctl, psql)" };
  const dir = mkdtempSync(join(tmpdir(), "stranger-pg-"));
  chmodSync(dir, 0o755);
  const data = join(dir, "data");
  const sockDir = join(dir, "sock");
  execFileSync("mkdir", ["-p", sockDir]);
  chmodSync(sockDir, 0o777);
  if (process.getuid?.() === 0) execFileSync("chown", ["-R", "postgres:postgres", dir]);
  const port = 20000 + Math.floor(Math.random() * 20000);
  const run = (cmd: string, args: string[]): string => {
    const [c, a] = asServerUser(join(bin, cmd), args);
    return execFileSync(c, a, { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
  };
  run("initdb", ["-D", data, "-U", "postgres", "--auth=trust", "-E", "UTF8", "--locale=C.UTF-8"]);
  run("pg_ctl", ["-D", data, "-o", `-c listen_addresses='' -c unix_socket_directories='${sockDir}' -c port=${port} -c fsync=off`, "-l", join(dir, "log"), "-w", "start"]);
  const pool = new pg.Pool({ host: sockDir, port, user: "postgres", database: "postgres", max: 4 });
  const psql = (args: string[], input?: string): string =>
    execFileSync(join(bin, "psql"), ["-h", sockDir, "-p", String(port), "-U", "postgres", "-d", "postgres", "-v", "ON_ERROR_STOP=1", "-X", "-q", ...args], {
      encoding: "utf8",
      ...(input !== undefined ? { input } : {}),
      stdio: ["pipe", "pipe", "pipe"],
      maxBuffer: 64 * 1024 * 1024,
    });
  return {
    port,
    sockDir,
    pool,
    psql,
    async stop() {
      await pool.end().catch(() => undefined);
      try {
        run("pg_ctl", ["-D", data, "-m", "immediate", "-w", "stop"]);
      } catch {
        /* already down */
      }
      rmSync(dir, { recursive: true, force: true });
    },
  };
}

// Supabase's own layout: three API roles, and every table created later in `public` is granted to them by default.
const ROLES_SQL = `
create role anon nologin noinherit;
create role authenticated nologin noinherit;
create role service_role nologin noinherit bypassrls;
grant usage on schema public to anon, authenticated, service_role;
alter default privileges for role postgres in schema public grant all on tables to anon, authenticated, service_role;
alter default privileges for role postgres in schema public grant all on functions to anon, authenticated, service_role;
alter default privileges for role postgres in schema public grant all on sequences to anon, authenticated, service_role;
create schema pagila;
grant usage on schema pagila to anon, authenticated, service_role;
alter default privileges for role postgres in schema pagila grant all on tables to anon, authenticated, service_role;
`;

/**
 * Every different state a table can be in for a stranger, on real data. Which of them a stranger can read is NOT asserted
 * from this list: the tests ask PostgreSQL itself (see oracle()).
 */
const SCENARIO_SQL = `
-- Chinook (schema public)
alter table employee enable row level security;                       -- RLS on, no policy: nothing for anon
alter table invoice enable row level security;
create policy invoice_public_read on invoice for select to anon using (true);
alter table track enable row level security;
create policy track_public_read on track for select to anon, authenticated using (true);
alter table album enable row level security;
create policy album_public_read on album for select to anon, authenticated using (true);
alter table artist enable row level security;
create policy artist_public_read on artist for select to anon, authenticated using (true);
alter table genre enable row level security;
create policy genre_public_read on genre for select to anon, authenticated using (true);
revoke all on invoice_line from anon;                                  -- no privilege at all: permission denied
-- customer, playlist, media_type, playlist_track: RLS off, default grants: readable

-- Pagila (schema pagila)
alter table pagila.customer enable row level security;                 -- RLS on, no policy
-- pagila.staff, pagila.address, city, country, store: RLS off

-- Clinical and passenger data (schema public)
alter table passengers enable row level security;
create policy survivors_only on passengers for select to anon using (survived = 1);   -- a policy that shows part of a table

-- A view over a table that has RLS on. Views run as their owner, so they skip the table's RLS unless security_invoker is set.
create view employee_contacts as select employee_id, first_name, last_name, email, phone from employee;
-- The same view done right.
create view employee_contacts_safe with (security_invoker = true) as select employee_id, first_name, last_name, email, phone from employee;

-- Functions
create function get_all_customers() returns setof customer language sql stable security definer as $$ select * from customer $$;
create function count_tracks() returns bigint language sql stable as $$ select count(*) from track $$;
create function add_two(a int, b int) returns int language sql immutable as $$ select a + b $$;
create table visit_log (id bigint generated always as identity primary key, at timestamptz not null default now());
create function log_visit() returns void language sql volatile as $$ insert into visit_log default values $$;

-- A table with nothing in it and RLS off
create table waitlist (id bigint generated always as identity primary key, email text);

analyze;
`;

const sh = (s: string): string => s.replace(/'/g, "''");

/** Roles, the four datasets, and the scenario. Throws if any dataset differs from its pinned hash. */
export function loadRealData(lab: PgLab): void {
  const bad = verifyDatasetHashes();
  if (bad.length > 0) throw new Error(`dataset check failed: ${bad.join("; ")}`);
  lab.psql([], ROLES_SQL);

  // Chinook creates and connects to its own database in its header; this cluster loads it into the working one.
  const chinook = readFileSync(join(DATA_DIR, "chinook.sql"), "utf8")
    .split("\n")
    .filter((l) => !/^DROP DATABASE|^CREATE DATABASE|^\\c /.test(l))
    .join("\n");
  lab.psql([], chinook);

  const pagila = readFileSync(join(DATA_DIR, "pagila-subset.sql"), "utf8").replace(/public\./g, "pagila.");
  lab.psql([], pagila);

  lab.psql([], `
create table public.diabetes (pregnancies int, glucose int, bloodpressure int, skinthickness int, insulin int, bmi numeric, diabetespedigreefunction numeric, age int, outcome int);
create table public.passengers (passengerid int primary key, survived int, pclass int, name text, sex text, age numeric, sibsp int, parch int, ticket text, fare numeric, cabin text, embarked text);
`);
  lab.psql(["-c", `\\copy public.diabetes from '${sh(join(DATA_DIR, "diabetes.csv"))}' with (format csv, header true)`]);
  lab.psql(["-c", `\\copy public.passengers from '${sh(join(DATA_DIR, "titanic.csv"))}' with (format csv, header true)`]);
  lab.psql([], SCENARIO_SQL);
}

/**
 * What PostgreSQL itself says a request as `anon` gets from a table: "rows" with the count, or the privilege error.
 * Independent of the REST layer and of Phase 4: a direct query under SET ROLE with the same transaction mode PostgREST uses.
 */
export async function oracle(lab: PgLab, schema: string, table: string): Promise<{ kind: "rows"; count: number } | { kind: "denied" } | { kind: "missing" }> {
  const c = await lab.pool.connect();
  try {
    await c.query("begin read only");
    await c.query("set local role anon");
    try {
      const r = await c.query(`select count(*)::int as n from "${schema}"."${table}"`);
      return { kind: "rows", count: (r.rows[0] as { n: number }).n };
    } catch (e) {
      const code = (e as { code?: string }).code;
      if (code === "42501") return { kind: "denied" };
      if (code === "42P01") return { kind: "missing" };
      throw e;
    }
  } finally {
    await c.query("rollback").catch(() => undefined);
    c.release();
  }
}

