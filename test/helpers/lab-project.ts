import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync } from "node:fs";
import { createServer, type Server } from "node:http";
import { fileURLToPath } from "node:url";
import { tmpdir } from "node:os";
import { dirname, extname, join, normalize, resolve, sep } from "node:path";
import { createGuard, type Guard } from "../../src/guard.js";
import { createLedger, type Ledger } from "../../src/ledger.js";
import { createRecorder, type Recorder } from "../../src/recorder.js";
import { createRedactor, type Redactor } from "../../src/redact.js";
import { runRecon } from "../../src/recon/recon.js";
import type { Handoff, Inventory } from "../../src/recon/inventory.js";
import { parseScope, type Scope } from "../../src/scope.js";
import type { PgLab } from "./pg-lab.js";
import { mintJwt, routeTransport, startStandIn, type StandIn, type StandInOptions } from "./pgrst-standin.js";

// The lab "project": the real Vite build in test/real/app/dist, served over loopback, talking to a Supabase-shaped
// REST endpoint (the stand-in of pgrst-standin.ts) over the real PostgreSQL lab. The secret protects nothing; it is the
// one test/real/app/mint.mjs signed the app's anon key with.

export const LAB_REF = "strangertestlabprojx";
export const LAB_JWT_SECRET = "stranger-test-lab-secret-protects-nothing-0001";
export const APP_HOST = "shop.chinook-lab.example";
export const APP_URL = `https://${APP_HOST}/`;
const HERE = dirname(fileURLToPath(import.meta.url));
// Compiled to dist/test/helpers; the built app stays in the source tree.
export const APP_DIST = ((): string => {
  for (const up of ["../../test/real/app/dist", "../../../test/real/app/dist", "../real/app/dist"]) {
    const p = resolve(HERE, up);
    if (existsSync(join(p, "index.html"))) return p;
  }
  return resolve(HERE, "../../../test/real/app/dist");
})();

const MIME: Record<string, string> = { ".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8", ".json": "application/json", ".map": "application/json" };

/** The anon key that is inside the built app, read from the build output itself. */
export function keyInBuiltApp(): string {
  const dir = join(APP_DIST, "assets");
  const file = readdirSync(dir).find((f) => f.endsWith(".js"));
  if (file === undefined) throw new Error(`no built bundle in ${dir}; run the app build in test/real/app`);
  const m = /eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/.exec(readFileSync(join(dir, file), "utf8"));
  if (m === null) throw new Error("no JWT in the built bundle");
  return m[0];
}


export function labScopeJson(over: { maxRequests?: number; now?: number; projects?: string[]; hosts?: string[] } = {}): Record<string, unknown> {
  const now = over.now ?? Date.now();
  const day = (ms: number): string => new Date(ms).toISOString();
  return {
    version: 1,
    authorization: {
      owner_name: "Chinook Lab Owner",
      owner_email: "owner@chinook-lab.example",
      permission_ref: "lab-ref-0001, the owner of this throwaway test project is the test suite itself",
      granted_on: day(now - 2 * 86_400_000).slice(0, 10),
    },
    window: { start: day(now - 86_400_000), end: day(now + 5 * 86_400_000) },
    environment: "staging",
    targets: { hosts: over.hosts ?? [APP_HOST], api_bases: [], supabase_projects: over.projects ?? [LAB_REF] },
    allowed_actions: ["read"],
    canary_tables: [],
    limits: { max_requests: over.maxRequests ?? 1000, max_requests_per_second: 5 },
    emergency_contact: { name: "Lab Contact", email: "contact@chinook-lab.example", phone: "+21620123456" },
  };
}

export const labScope = (over: Parameters<typeof labScopeJson>[0] = {}): Scope => parseScope(labScopeJson(over));

export interface LabProject {
  standIn: StandIn;
  anonKey: string;
  transport: typeof fetch;
  /** Every request the guard let out, as the transport saw it. */
  sent: { method: string; url: string }[];
  scope: Scope;
  evidenceDir: string;
  guard: Guard;
  ledger: Ledger;
  recorder: Recorder;
  redactor: Redactor;
  recon(): Promise<{ inventory: Inventory; handoff: Handoff }>;
  close(): Promise<void>;
}

export interface LabProjectOptions {
  standIn?: Partial<Pick<StandInOptions, "countModes" | "maxRows" | "opaqueKeys">>;
  /** Extra keys the gateway accepts as apikey (for instance a key whose signature the database server will refuse). */
  extraValidKeys?: string[];
  maxRequests?: number;
  scope?: Scope;
  /** The secret the database layer verifies JWTs with. Default: the one the app's key was signed with. A different one makes the app's key a dead key. */
  jwtSecret?: string;
  /** Called with the guard options, for a test that builds its own guard (from a scope file). */
  guardFor?: (transport: typeof fetch) => Guard;
}

export async function startLabProject(lab: PgLab, o: LabProjectOptions = {}): Promise<LabProject> {
  const anonKey = keyInBuiltApp();
  const standIn = await startStandIn({
    pool: lab.pool,
    jwtSecret: o.jwtSecret ?? LAB_JWT_SECRET,
    schemas: ["public", "pagila"],
    validKeys: [anonKey, ...(o.extraValidKeys ?? []), ...Object.keys(o.standIn?.opaqueKeys ?? {})],
    ...o.standIn,
  });
  const app: Server = createServer((req, res) => {
    const p = decodeURIComponent((req.url ?? "/").split("?")[0]!);
    const file = normalize(join(APP_DIST, p === "/" ? "index.html" : p));
    if (!file.startsWith(APP_DIST + sep)) {
      res.writeHead(403).end();
      return;
    }
    try {
      if (!statSync(file).isFile()) throw new Error("not a file");
      res.writeHead(200, { "content-type": MIME[extname(file)] ?? "application/octet-stream" }).end(readFileSync(file));
    } catch {
      res.writeHead(404, { "content-type": "text/plain" }).end("not found");
    }
  });
  await new Promise<void>((ok) => app.listen(0, "127.0.0.1", ok));
  const appPort = (app.address() as { port: number }).port;

  const route = routeTransport({ [APP_HOST]: `http://127.0.0.1:${appPort}`, [`${LAB_REF}.supabase.co`]: `http://127.0.0.1:${standIn.port}` });
  const sent: { method: string; url: string }[] = [];
  const transport = ((input: Parameters<typeof fetch>[0], init?: Parameters<typeof fetch>[1]) => {
    sent.push({ method: init?.method ?? "GET", url: typeof input === "string" ? input : input instanceof URL ? input.href : input.url });
    return route(input, init);
  }) as typeof fetch;

  const scope = o.scope ?? labScope(o.maxRequests !== undefined ? { maxRequests: o.maxRequests } : {});
  const evidenceDir = mkdtempSync(join(tmpdir(), "st-evidence-"));
  const guard = o.guardFor?.(transport) ?? createGuard(scope, { transport, sleep: async () => undefined, killFile: join(evidenceDir, "STOP") });
  const redactor = createRedactor({ extraTerms: [scope.authorization.owner_name, scope.emergency_contact.name] });
  const ledger = createLedger(scope, { dir: join(evidenceDir, "ledger"), redactor });
  const recorder = createRecorder(guard, ledger);

  return {
    standIn,
    anonKey,
    transport,
    sent,
    scope,
    evidenceDir,
    guard,
    ledger,
    recorder,
    redactor,
    recon: () => runRecon({ guard, recorder, redactor, target: APP_URL, skipExposure: true, skipSourceMaps: true }),
    close: async () => {
      await standIn.close();
      await new Promise<void>((ok) => app.close(() => ok()));
      rmSync(evidenceDir, { recursive: true, force: true });
    },
  };
}

/** A copy of a JWT whose signature is wrong, for the "key the server refuses" case. */
export function corruptSignature(jwt: string): string {
  const [h, p, s] = jwt.split(".");
  return `${h}.${p}.${s!.slice(0, -4)}${s!.endsWith("AAAA") ? "BBBB" : "AAAA"}`;
}

/** The same key, signed with a different secret, as a project that rotated its JWT secret would see an old key. */
export function resignedWithOtherSecret(jwt: string, secret: string): string {
  return mintJwt(secret, JSON.parse(Buffer.from(jwt.split(".")[1]!, "base64url").toString("utf8")) as Record<string, unknown>);
}

