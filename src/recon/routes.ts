// Route and endpoint crawler, the pure half: what a page, a bundle, robots.txt and a sitemap say about the app's own URLs.
// The sending half (which URLs to ask for, and how many) is recon.ts. Linear scans only, as in extract.ts.

const MAX_HITS = 2000;
const WS = "[ \\t\\r\\n]";

export interface PathHit {
  path: string;
  offset: number;
}

function each(re: RegExp, text: string, fn: (m: RegExpExecArray) => void): void {
  re.lastIndex = 0;
  let n = 0;
  for (let m = re.exec(text); m !== null && n++ < MAX_HITS; m = re.exec(text)) fn(m);
}

// --- Client-side routes -----------------------------------------------------------------------------------------

// `path:"/admin"` (a route object, which a minifier leaves as written) and `path="/admin"` (JSX in source).
// Only absolute paths and the catch-all count: a relative `path:"users"` belongs to a parent we cannot place.
const ROUTE_PATH_RE = new RegExp(`(?<![A-Za-z0-9_$])path${WS}{0,8}[:=]${WS}{0,8}\\{?${WS}{0,8}(["'\`])(\\/[A-Za-z0-9_\\-/:*.]{0,100}|\\*)\\1`, "g");

export function clientRoutes(text: string): PathHit[] {
  const out: PathHit[] = [];
  each(ROUTE_PATH_RE, text, (m) => out.push({ path: m[2]!, offset: m.index }));
  return out;
}

// --- Same-origin API endpoints ----------------------------------------------------------------------------------

// A string literal that starts with /api/ . A template literal ends at `${`, which is where the dynamic part begins.
const API_PATH_RE = /["'`](\/api\/[A-Za-z0-9_\-./[\]:]{1,120})/g;
const GRAPHQL_PATH_RE = /["'`](\/(?:[A-Za-z0-9_-]{1,40}\/){0,3}graphql)(?![A-Za-z0-9_-])/g;

// A path that a LIBRARY writes into a URL it builds, not an endpoint of the application. supabase-js ships realtime-js,
// which builds its URL with `pathname = "/api/broadcast"` and `pathname + "/api/broadcast"`; every Supabase app therefore contains the string, and reporting it made
// every Supabase app look like it had a custom API of its own (and would have sent the anonymous checks to a path that
// does not exist). Only that exact shape is skipped: `fetch("/api/broadcast")` in application code is still reported.
const VENDOR_API_PATHS = new Set(["/api/broadcast"]);
const PATHNAME_ASSIGNMENT_BEFORE = /\.pathname[ \t]*[=+][ \t]*$/; // `.pathname = "/x"` and `.pathname + "/x"`

export function apiPaths(text: string): PathHit[] {
  const out: PathHit[] = [];
  each(API_PATH_RE, text, (m) => {
    const path = m[1]!.replace(/[.:]+$/, "");
    if (VENDOR_API_PATHS.has(path) && PATHNAME_ASSIGNMENT_BEFORE.test(text.slice(Math.max(0, m.index - 24), m.index))) return;
    out.push({ path, offset: m.index });
  });
  return out;
}

export function graphqlPaths(text: string): PathHit[] {
  const out: PathHit[] = [];
  each(GRAPHQL_PATH_RE, text, (m) => out.push({ path: m[1]!, offset: m.index }));
  return out;
}

// --- Next.js ----------------------------------------------------------------------------------------------------

export interface NextInfo {
  buildId?: string;
  /** Routes taken from App Router chunk names and the pages manifest. */
  routes: string[];
  /** Server action ids found in bundles and in forms. */
  serverActions: { id: string; name?: string }[];
}

const NEXT_BUILD_ID_RE = /\/_next\/static\/([A-Za-z0-9_-]{6,40})\/_(?:buildManifest|ssgManifest)\.js/;
const NEXT_DATA_BUILD_ID_RE = /"buildId"[ \t]{0,4}:[ \t]{0,4}"([A-Za-z0-9_-]{6,40})"/;
// static/chunks/app/<route>/page-<hash>.js : the App Router names each page's chunk after its route.
const NEXT_APP_CHUNK_RE = /static\/chunks\/app\/([A-Za-z0-9_\-/[\]()@.]{0,200}?)\/?(?:page|route)-[0-9a-f]{8,32}\.js/g;
const NEXT_PAGES_CHUNK_RE = /static\/chunks\/pages\/([A-Za-z0-9_\-/[\]]{1,200})-[0-9a-f]{8,32}\.js/g;
const SERVER_REF_RE = /createServerReference\)?\([ \t\r\n]{0,8}"([0-9a-f]{40,64})"(?:[^)]{0,200}?,[ \t\r\n]{0,8}"([A-Za-z_$][A-Za-z0-9_$]{0,60})")?/g;
const ACTION_FIELD_RE = /\$ACTION_ID_([0-9a-f]{40,64})/g;

/** Turns an App Router chunk path into the URL it serves: route groups `(g)` and parallel slots `@s` are not part of it. */
export function appRouteFromChunk(dir: string): string {
  const parts = dir.split("/").filter((p) => p !== "" && !(p.startsWith("(") && p.endsWith(")")) && !p.startsWith("@"));
  return `/${parts.join("/")}`;
}

export function nextInfo(text: string): NextInfo {
  const routes = new Set<string>();
  const actions = new Map<string, { id: string; name?: string }>();
  const buildId = NEXT_BUILD_ID_RE.exec(text)?.[1] ?? NEXT_DATA_BUILD_ID_RE.exec(text)?.[1];
  each(NEXT_APP_CHUNK_RE, text, (m) => routes.add(appRouteFromChunk(m[1] ?? "")));
  each(NEXT_PAGES_CHUNK_RE, text, (m) => {
    const p = `/${m[1]!}`;
    routes.add(p === "/index" ? "/" : p.replace(/\/index$/, ""));
  });
  each(SERVER_REF_RE, text, (m) => {
    if (!actions.has(m[1]!)) actions.set(m[1]!, { id: m[1]!, ...(m[2] !== undefined ? { name: m[2] } : {}) });
  });
  each(ACTION_FIELD_RE, text, (m) => {
    if (!actions.has(m[1]!)) actions.set(m[1]!, { id: m[1]! });
  });
  return { ...(buildId !== undefined ? { buildId } : {}), routes: [...routes].sort(), serverActions: [...actions.values()] };
}

/** Routes named by a Next.js pages-router `_buildManifest.js`: its keys are the route patterns. */
export function nextManifestRoutes(manifest: string): string[] {
  const out = new Set<string>();
  each(/["'](\/[A-Za-z0-9_\-/[\]]{0,200})["'][ \t\r\n]{0,4}:[ \t\r\n]{0,4}\[/g, manifest, (m) => {
    if (m[1] !== "/_app" && m[1] !== "/_error" && m[1] !== "/_document") out.add(m[1]!);
  });
  return [...out].sort();
}

// --- robots.txt and sitemaps ------------------------------------------------------------------------------------

export interface Robots {
  disallow: string[];
  allow: string[];
  sitemaps: string[];
}

export function parseRobots(text: string): Robots {
  const disallow = new Set<string>();
  const allow = new Set<string>();
  const sitemaps = new Set<string>();
  let lines = 0;
  for (const raw of text.split(/\r?\n/)) {
    if (++lines > 5000) break;
    const line = raw.replace(/#.*$/, "").trim();
    const colon = line.indexOf(":");
    if (colon === -1) continue;
    const key = line.slice(0, colon).trim().toLowerCase();
    const value = line.slice(colon + 1).trim();
    if (value === "" || value.length > 300) continue;
    if (key === "disallow" && value.startsWith("/")) disallow.add(value);
    else if (key === "allow" && value.startsWith("/")) allow.add(value);
    else if (key === "sitemap" && /^https?:\/\//i.test(value)) sitemaps.add(value);
  }
  return { disallow: [...disallow], allow: [...allow], sitemaps: [...sitemaps] };
}

/** `<loc>` values of a sitemap or sitemap index, capped. */
export function parseSitemap(xml: string): { urls: string[]; isIndex: boolean } {
  const urls: string[] = [];
  const isIndex = /<sitemapindex[\s>]/i.test(xml.slice(0, 2000));
  each(/<loc>[ \t\r\n]{0,8}([^<\s]{1,2048})[ \t\r\n]{0,8}<\/loc>/gi, xml, (m) => {
    if (urls.length < 500) urls.push(m[1]!.replace(/&amp;/g, "&"));
  });
  return { urls, isIndex };
}
