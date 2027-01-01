import { randomBytes } from "node:crypto";
import type { Guard } from "../guard.js";
import type { Redactor } from "../redact.js";
import type { Recorder } from "../recorder.js";
import { detectWafChallenge } from "../security/waf.js";
import { VERSION } from "../version.js";
import { EXPOSURE_PROBES, answerOf, baselinePaths, expectsHtmlPage, headSaysBinary, isFallback, isHtml, verifyContent, type Answer, type ExposureProbe, type ExposureResult } from "./exposure.js";
import { EMPTY_EXTRACTED, extractConfig, type Extracted, type FirebaseHit, type KeyHit } from "./extract.js";
import { createFetcher, ReconAbort, type Fetcher, type Reach } from "./fetcher.js";
import { fingerprint } from "./fingerprint.js";
import { decodeEntities, resolveUrl, scanTags } from "./html.js";
import { fingerprint12 } from "./keys.js";
import { sanitizeInventory, type ApiBaseReport, type FirebaseProjectReport, type Handoff, type Inventory, type KeyReport, type ReconResult, type ResourceReport, type SourceMapReport, type SupabaseProjectReport, type ThirdPartyReport } from "./inventory.js";
import { enumerateResources, mergeResources, type MergedResource, type ResourceHit } from "./resources.js";
import { apiPaths, clientRoutes, graphqlPaths, nextInfo, nextManifestRoutes, parseRobots, parseSitemap } from "./routes.js";
import { decodeInlineMap, describeSource, findSourceMapRef, leaksHomeDir, parseSourceMap } from "./sourcemap.js";

// Recon: the orchestrator. Reads a target the way a stranger's browser would (the page, the scripts it loads, the maps
// and well-known files next to them) and writes down what is there: the stack, the backend it talks to, the keys and
// names in its public code, and the files that answer when they should not. It sends only GET and HEAD, never follows
// a request outside the scope, never logs in, never guesses credentials, and never sends a request to the backend
// (Supabase, Firebase, an API) it finds: pointing the anonymous checks at those is the next section's job, and only
// for hosts the scope declares.
//
// Order is by value when the request budget is short: page, scripts, well-known files, source maps, GraphQL, then the
// exposure probes (whose list starts with the most serious paths). What is not done for want of budget is listed in
// `notTested`.

export interface ReconOptions {
  guard: Guard;
  recorder: Recorder;
  redactor: Redactor;
  /** The page to start from. https only. Its host must be in the scope. */
  target: string;
  /** Most requests recon may attempt. Default: 40% of what the guard has left, at most 300. */
  maxRequests?: number;
  /** Most script files to read. Default 60. */
  maxScripts?: number;
  /** Most source maps to read. Default 12. */
  maxSourceMaps?: number;
  /** Leave out the exposed-file probes / the source-map check. */
  skipExposure?: boolean;
  skipSourceMaps?: boolean;
  now?: () => number;
  /** Test seam: the random part of the made-up paths used to learn how the host answers a path that does not exist. */
  nonce?: () => string;
}

type Origin = "bundle" | "page" | "source-map";

const SCRIPT_EXT = /\.(?:m?js|cjs|jsx|tsx?)$/i;
const MAX_URL_PATH = 600;

const STATIC_IMPORT_RE = /(?:from|import)[ \t]{0,4}\(?[ \t]{0,4}["'`]((?:\.{1,2}\/)[A-Za-z0-9_@\-./]{1,200}\.m?js)["'`]/g;
const NEXT_CHUNK_RE = /["'`](static\/chunks\/[A-Za-z0-9_@\-./[\]()]{1,200}\.js)/g;

// Hosts that appear in nearly every bundle and are not an application's backend.
const NOISE = [
  "w3.org", "reactjs.org", "react.dev", "github.com", "githubusercontent.com", "mozilla.org", "fb.me", "facebook.com", "google.com", "googleapis.com", "gstatic.com",
  "googletagmanager.com", "google-analytics.com", "googlesyndication.com", "doubleclick.net", "jsdelivr.net", "unpkg.com", "cdnjs.cloudflare.com", "youtube.com", "twitter.com", "x.com",
  "schema.org", "npmjs.com", "stackoverflow.com", "wikipedia.org", "radix-ui.com", "tailwindcss.com", "nextjs.org", "lovable.dev", "gpteng.co", "localhost", "example.com", "xmlns.com", "ietf.org",
];
const isNoise = (host: string): boolean => NOISE.some((n) => host === n || host.endsWith(`.${n}`));
const API_PATH = /(?:^|\/)(?:api|v\d{1,2}|graphql|rest|trpc|rpc|functions|backend|gateway)(?:\/|$)/i;
const API_HOST = /^(?:api|backend|gateway|graphql|server)[.-]/i;

const tally = <T>(xs: readonly T[], key: (x: T) => string): Map<string, number> => {
  const m = new Map<string, number>();
  for (const x of xs) m.set(key(x), (m.get(key(x)) ?? 0) + 1);
  return m;
};

interface Source {
  id: number;
  where: string;
}

interface Seen<T> {
  hit: T;
  src: Source;
}

export async function runRecon(opts: ReconOptions): Promise<ReconResult> {
  const { guard, recorder, redactor } = opts;
  const now = opts.now ?? Date.now;
  const startedAt = now();
  let target: URL;
  try {
    target = new URL(opts.target);
  } catch {
    throw new ReconAbort("INVALID_REQUEST", "the target is not a valid URL");
  }
  if (target.protocol !== "https:") throw new ReconAbort("INVALID_REQUEST", "the target must be an https URL");
  const origin = target.origin;
  const cap = Math.max(1, opts.maxRequests ?? Math.min(300, Math.floor(guard.stats().remaining * 0.4)));
  const maxScripts = opts.maxScripts ?? 60;
  const maxMaps = opts.skipSourceMaps === true ? 0 : opts.maxSourceMaps ?? 12;
  const f: Fetcher = createFetcher({ guard, recorder, maxRequests: cap });

  // What each later stage will need, so that scripts do not eat the whole cap. Capped at 60% of it.
  const laterNeed = (opts.skipExposure === true ? 0 : EXPOSURE_PROBES.length + 4) + maxMaps + 8;
  const reserve = Math.min(laterNeed, Math.floor(cap * 0.6));

  // --- state ---------------------------------------------------------------------------------------------------
  let sourceCount = 0;
  const loc = (url: string, offset?: number): string => {
    try {
      const u = new URL(url);
      const p = (u.origin === origin ? u.pathname : `${u.origin}${u.pathname}`).slice(0, MAX_URL_PATH);
      return offset === undefined ? p : `${p}@${offset}`;
    } catch {
      return "?";
    }
  };
  const supUrls: Seen<{ url: string; ref: string; offset: number }>[] = [];
  const keyHits: Seen<KeyHit>[] = [];
  const firebaseHits: Seen<FirebaseHit>[] = [];
  const thirdParty = new Map<string, ThirdPartyReport & { value: string }>();
  const urlHits: Seen<{ url: string }>[] = [];
  const markers = new Set<string>();
  const resourceHits: Record<Origin, ResourceHit[]> = { bundle: [], page: [], "source-map": [] };
  const routeVia = new Map<string, Set<string>>();
  const apiPathCount = new Map<string, number>();
  const gqlPaths = new Set<string>();
  const actions = new Map<string, { id: string; name?: string }>();
  let nextBuildId: string | undefined;
  let otherJwts = 0;
  const allKeyValues = new Set<string>();
  const notTested: string[] = [];
  const addRoute = (path: string, via: string): void => {
    if (routeVia.size >= 400 && !routeVia.has(path)) return;
    let v = routeVia.get(path);
    if (v === undefined) routeVia.set(path, (v = new Set()));
    v.add(via);
  };

  const ingest = (text: string, where: string, from: Origin): Extracted => {
    const src: Source = { id: ++sourceCount, where };
    const x = text.length > 0 ? extractConfig(text, now()) : EMPTY_EXTRACTED();
    for (const u of x.supabaseUrls) supUrls.push({ hit: u, src });
    for (const k of x.keys) {
      keyHits.push({ hit: k, src });
      allKeyValues.add(k.value);
    }
    for (const fb of x.firebase) {
      firebaseHits.push({ hit: fb, src });
      if (fb.apiKey !== undefined) allKeyValues.add(fb.apiKey);
    }
    for (const t of x.thirdParty) {
      const key = `${t.provider}\u0000${t.value}`;
      const have = thirdParty.get(key);
      if (have !== undefined) have.count++;
      else thirdParty.set(key, { provider: t.provider, kind: t.kind, ...(t.identifier ? { id: t.value } : { fingerprint: fingerprint12(t.value) }), length: t.value.length, count: 1, where: `${where}@${t.offset}`, value: t.value });
      if (!t.identifier) allKeyValues.add(t.value);
    }
    for (const u of x.urls) urlHits.push({ hit: { url: u.url }, src });
    for (const m of x.markers) markers.add(m);
    otherJwts += x.otherJwts;
    resourceHits[from].push(...enumerateResources(text));
    for (const r of clientRoutes(text)) addRoute(r.path, from === "page" ? "page" : "client-router");
    for (const a of apiPaths(text)) apiPathCount.set(a.path, (apiPathCount.get(a.path) ?? 0) + 1);
    for (const g of graphqlPaths(text)) gqlPaths.add(g.path);
    const n = nextInfo(text);
    if (n.buildId !== undefined) nextBuildId ??= n.buildId;
    for (const r of n.routes) addRoute(r, "next-chunk");
    for (const a of n.serverActions) if (!actions.has(a.id)) actions.set(a.id, a);
    return x;
  };

  const requestsSkipped = (): Record<string, number> => Object.fromEntries(tally(f.skipped, (s) => s.why));
  let aborted: { code: string; message: string } | undefined;
  let blockedByWaf = false;
  let blockedReason: string | undefined;

  // --- stages --------------------------------------------------------------------------------------------------
  let page: Inventory["page"] = { url: loc(opts.target), status: null, contentType: "", redirects: 0 };
  let pageHeaders: Record<string, string> = {};
  let pageHtml: string | null = null;
  const scriptUrls: string[] = [];
  const fetched: { url: string; path: string; bytes: number; text: string }[] = [];
  const externalHosts = new Map<string, { scope: Reach; mentions: number }>();
  const notFetched = new Map<string, number>();
  const bump = (m: Map<string, number>, k: string): void => void m.set(k, (m.get(k) ?? 0) + 1);
  const sourceMaps: SourceMapReport[] = [];
  /** Source map references seen in scripts, by script URL. */
  const mapRefs = new Map<string, string>();
  const graphql: Inventory["routes"]["graphql"] = [];
  const exposure: ExposureResult[] = [];
  let robotsDisallow: string[] = [];
  const sitemap = { urls: 0, samePathCount: 0, foreignHosts: 0 };

  try {
    // 1. The page.
    const root = await f.get(opts.target, "recon.page", { follow: 3 });
    if (!root.ok) {
      const code = root.why === "out_of_scope" ? "OUT_OF_SCOPE" : root.why === "platform_blocked" ? "PLATFORM_BLOCKED" : root.code ?? "TRANSPORT";
      throw new ReconAbort(code, `the target page could not be read (${root.why})`);
    }
    const got = root.got;
    const ct = (got.headers["content-type"] ?? "").split(";")[0]!.trim().toLowerCase();
    page = {
      url: loc(got.url),
      status: got.status,
      contentType: ct,
      redirects: got.hops.length,
      headerNames: Object.keys(got.headers).map((k) => k.toLowerCase()).sort(),
    };
    pageHeaders = got.headers;
    const waf = detectWafChallenge(got.headers, got.status);
    if (waf.detected) {
      blockedByWaf = true;
      blockedReason = `WAF/anti-bot challenge (${waf.provider ?? "unknown"}, ${waf.matchedHeader ?? "?"}) detected on ${loc(got.url)} (HTTP ${got.status}); stopped further recon requests.`;
      notTested.push(blockedReason);
      throw new ReconAbort("TRANSPORT", blockedReason);
    }
    const finalUrl = got.url;
    const finalOrigin = new URL(finalUrl).origin;
    if (finalOrigin !== origin) notTested.push(`the page redirected to ${new URL(finalUrl).host}; recon continued there because it is in scope`);
    if (isHtml(ct, got.body)) {
      pageHtml = got.body;
      const tags = scanTags(got.body, new Set(["script", "link", "base"]));
      const baseHref = tags.find((t) => t.name === "base")?.attrs["href"];
      const base = (baseHref !== undefined ? resolveUrl(decodeEntities(baseHref), finalUrl) : null) ?? finalUrl;
      ingest(got.body, loc(finalUrl), "page");
      for (const t of tags) {
        if (t.name === "script" && t.attrs["src"] !== undefined) {
          const u = resolveUrl(decodeEntities(t.attrs["src"]), base);
          if (u !== null) scriptUrls.push(u);
        } else if (t.name === "script" && t.body !== "") ingest(t.body, `${loc(finalUrl)}#inline`, "page");
        else if (t.name === "link" && t.attrs["href"] !== undefined) {
          const rel = (t.attrs["rel"] ?? "").toLowerCase();
          if (rel.includes("modulepreload") || (rel.includes("preload") && t.attrs["as"] === "script")) {
            const u = resolveUrl(decodeEntities(t.attrs["href"]), base);
            if (u !== null) scriptUrls.push(u);
          }
        }
      }
    } else {
      notTested.push(`the page answered ${got.status} ${ct === "" ? "without a content type" : ct}, not HTML: no scripts to read`);
    }

    // 2. Scripts: those the page names, then what they import.
    const queue: string[] = [];
    const queued = new Set<string>();
    const enqueue = (u: string): void => {
      const key = u.replace(/\?.*$/, "");
      if (queued.has(key)) return;
      queued.add(key);
      const o = new URL(u).origin;
      if (o !== origin && o !== new URL(finalUrl).origin) {
        const where = f.reach(u);
        if (where !== "in_scope") {
          const h = new URL(u).host;
          const e = externalHosts.get(h) ?? { scope: where, mentions: 0 };
          e.mentions++;
          externalHosts.set(h, e);
          return;
        }
      }
      queue.push(u);
    };
    scriptUrls.forEach(enqueue);

    const discover = (text: string, from: string): void => {
      const add = (ref: string, rootRelative: boolean): void => {
        const u = resolveUrl(ref, rootRelative ? `${origin}/` : from);
        if (u !== null && SCRIPT_EXT.test(new URL(u).pathname)) enqueue(u);
      };
      STATIC_IMPORT_RE.lastIndex = 0;
      let n = 0;
      for (let m = STATIC_IMPORT_RE.exec(text); m !== null && n++ < 400; m = STATIC_IMPORT_RE.exec(text)) add(m[1]!, false);
      NEXT_CHUNK_RE.lastIndex = 0;
      n = 0;
      for (let m = NEXT_CHUNK_RE.exec(text); m !== null && n++ < 400; m = NEXT_CHUNK_RE.exec(text)) {
        const u = resolveUrl(`/_next/${m[1]!}`, `${origin}/`);
        if (u !== null) enqueue(u);
      }
      // Vite lists every lazy chunk of a route in __vite__mapDeps([...]); the entries are relative to the site root.
      const i = text.indexOf("__vite__mapDeps=");
      if (i !== -1) {
        const slice = text.slice(i, i + 40_000);
        const start = slice.indexOf("[");
        const end = start === -1 ? -1 : slice.indexOf("]", start);
        if (end !== -1) for (const m of slice.slice(start, end).matchAll(/"([A-Za-z0-9_@\-./]{1,200}\.m?js)"/g)) add(m[1]!, true);
      }
    };

    const headroom = (): number => f.remaining() - reserve;
    let nScripts = 0;
    while (queue.length > 0 && nScripts < maxScripts && headroom() > 0) {
      const url = queue.shift()!;
      const r = await f.get(url, `recon.js.${++nScripts}`);
      if (!r.ok) {
        bump(notFetched, r.why);
        continue;
      }
      const g = r.got;
      const gct = (g.headers["content-type"] ?? "").split(";")[0]!.trim().toLowerCase();
      if (g.status !== 200 || isHtml(gct, g.body)) {
        bump(notFetched, g.status !== 200 ? `http ${g.status}` : "answered with a page, not a script");
        continue;
      }
      fetched.push({ url: g.url, path: loc(g.url), bytes: Buffer.byteLength(g.body), text: "" });
      ingest(g.body, loc(g.url), "bundle");
      discover(g.body, g.url);
      const ref = findSourceMapRef(g.body);
      if (ref !== null) mapRefs.set(g.url, ref);
    }
    if (queue.length > 0) {
      notFetched.set("request cap", (notFetched.get("request cap") ?? 0) + queue.length);
      notTested.push(`${queue.length} script file(s) were not read because of the script or request limit; names and routes in them are missing`);
    }

    // 3. robots.txt and one sitemap.
    if (headroom() + reserve > 4) {
      const robots = await f.get(`${origin}/robots.txt`, "recon.robots");
      let sitemapUrl = `${origin}/sitemap.xml`;
      if (robots.ok && robots.got.status === 200 && !isHtml((robots.got.headers["content-type"] ?? "").split(";")[0]!, robots.got.body)) {
        const rb = parseRobots(robots.got.body);
        robotsDisallow = rb.disallow.slice(0, 100);
        for (const d of robotsDisallow) if (!d.includes("*") && !d.includes("$")) addRoute(d.replace(/\/$/, "") || "/", "robots-disallow");
        const same = rb.sitemaps.find((s) => resolveUrl(s, origin)?.startsWith(`${origin}/`) === true);
        if (same !== undefined) sitemapUrl = same;
      }
      const sm = await f.get(sitemapUrl, "recon.sitemap");
      if (sm.ok && sm.got.status === 200 && !isHtml((sm.got.headers["content-type"] ?? "").split(";")[0]!, sm.got.body)) {
        const parsed = parseSitemap(sm.got.body);
        sitemap.urls = parsed.urls.length;
        const foreign = new Set<string>();
        for (const u of parsed.urls) {
          try {
            const pu = new URL(u);
            if (pu.host === target.host && !parsed.isIndex) {
              sitemap.samePathCount++;
              if (sitemap.samePathCount <= 200) addRoute(pu.pathname.replace(/\/$/, "") || "/", "sitemap");
            } else foreign.add(pu.host);
          } catch {
            /* skip */
          }
        }
        sitemap.foreignHosts = foreign.size;
        if (parsed.isIndex) notTested.push("the sitemap is an index; the sitemaps it lists were not read");
      }
    }

    // 4. Next.js pages-router manifest, when a build id was seen.
    if (nextBuildId !== undefined && headroom() + reserve > 3) {
      const man = await f.get(`${origin}/_next/static/${nextBuildId}/_buildManifest.js`, "recon.next.manifest");
      if (man.ok && man.got.status === 200 && !isHtml("", man.got.body)) for (const r of nextManifestRoutes(man.got.body)) addRoute(r, "next-manifest");
    }

    // 5. Source maps.
    if (maxMaps > 0) {
      const scripts = fetched.map((s) => s.url);
      const withRef = scripts.filter((u) => mapRefs.has(u));
      const without = [...fetched].filter((s) => !mapRefs.has(s.url)).sort((a, b) => b.bytes - a.bytes).slice(0, 3).map((s) => s.url);
      const plan: { script: string; map: string | null; via: SourceMapReport["via"]; inline?: string }[] = [];
      for (const s of withRef) {
        const ref = mapRefs.get(s)!;
        const inline = decodeInlineMap(ref);
        if (inline !== null) plan.push({ script: s, map: null, via: "inline", inline });
        else {
          const u = resolveUrl(ref, s);
          if (u !== null) plan.push({ script: s, map: u, via: "comment" });
        }
      }
      for (const s of without) plan.push({ script: s, map: `${s.replace(/\?.*$/, "")}.map`, via: "guess" });
      let n = 0;
      for (const p of plan) {
        if (n >= maxMaps) {
          notTested.push(`${plan.length - n} source map reference(s) were not checked (limit ${maxMaps})`);
          break;
        }
        let text: string | null = p.inline ?? null;
        let status: number | null = null;
        let truncated = false;
        let mapLoc = "(inline)";
        if (text === null && p.map !== null) {
          n++;
          mapLoc = loc(p.map);
          const r = await f.get(p.map, `recon.map.${n}`);
          if (!r.ok) {
            sourceMaps.push({ script: loc(p.script), map: mapLoc, via: p.via, status: "inconclusive", httpStatus: null, reason: `not requested (${r.why})` });
            continue;
          }
          status = r.got.status;
          truncated = r.got.truncated;
          const mct = (r.got.headers["content-type"] ?? "").split(";")[0]!.trim().toLowerCase();
          if (status !== 200 || isHtml(mct, r.got.body)) {
            sourceMaps.push({ script: loc(p.script), map: mapLoc, via: p.via, status: status === 404 || status === 200 || status === 403 ? "not_found" : "inconclusive", httpStatus: status, reason: status === 200 ? "the host answered with a page, not a map" : `http ${status}` });
            continue;
          }
          text = r.got.body;
        } else if (text !== null) n++;
        const parsed = text === null ? null : parseSourceMap(text);
        if (parsed === null) {
          sourceMaps.push({ script: loc(p.script), map: mapLoc, via: p.via, status: "inconclusive", httpStatus: status, reason: "the answer is not a source map" });
          continue;
        }
        const described = parsed.sources.map((s) => ({ raw: s, ...describeSource(s) }));
        const first = described.filter((d) => d.party === "first");
        sourceMaps.push({
          script: loc(p.script),
          map: mapLoc,
          via: p.via,
          status: "exposed",
          httpStatus: status,
          sources: { total: described.length, firstParty: first.length, thirdParty: described.filter((d) => d.party === "third").length, tooling: described.filter((d) => d.party === "tooling").length },
          hasSourcesContent: parsed.hasSourcesContent,
          truncated: truncated || parsed.truncated,
          paths: first.slice(0, 60).map((d) => d.path),
          homeDirectoryLeaked: described.some((d) => leaksHomeDir(d.raw)),
        });
        // The original source is the best thing to read for names: nothing is minified, and every file is there.
        for (let i = 0; i < described.length; i++) {
          const c = parsed.contents[i];
          if (c !== null && c !== undefined && described[i]!.party === "first") ingest(c, `${mapLoc}:${described[i]!.path}`, "source-map");
        }
      }
    } else if (opts.skipSourceMaps === true) notTested.push("source maps were not checked (switched off)");

    // 6. GraphQL, when the code or the page hints at it. A GET of `{__typename}` reads nothing.
    const gqlHinted = gqlPaths.size > 0 || markers.has("graphql");
    if (gqlHinted && headroom() + reserve > 2) {
      const candidates = new Set<string>([...gqlPaths].filter((p) => p.startsWith("/")));
      if (candidates.size === 0) ["/graphql", "/api/graphql"].forEach((p) => candidates.add(p));
      let n = 0;
      for (const p of [...candidates].slice(0, 4)) {
        const r = await f.get(`${origin}${p}?query=%7B__typename%7D`, `recon.graphql.${++n}`);
        if (!r.ok) {
          graphql.push({ path: p, status: "inconclusive", httpStatus: null });
          continue;
        }
        const body = r.got.body.slice(0, 20_000);
        let status: "answers" | "present" | "not_found" | "inconclusive" = "inconclusive";
        try {
          const j: unknown = JSON.parse(body);
          const d = typeof j === "object" && j !== null ? (j as Record<string, unknown>) : {};
          if (typeof d["data"] === "object" && d["data"] !== null && "__typename" in (d["data"] as object)) status = "answers";
          else if (Array.isArray(d["errors"])) status = "present";
        } catch {
          if (r.got.status === 404) status = "not_found";
          else if ([400, 405, 415].includes(r.got.status) && /graphql|query/i.test(body) && !isHtml("", body)) status = "present";
        }
        if (r.got.status === 404 && status === "inconclusive") status = "not_found";
        graphql.push({ path: p, status, httpStatus: r.got.status });
      }
    }

    // 7. Files that should not answer.
    if (opts.skipExposure === true) notTested.push("exposed-file probes were not run (switched off)");
    else await probeExposure(f, origin, (opts.nonce ?? (() => randomBytes(6).toString("hex")))(), exposure, notTested);
  } catch (e) {
    if (!(e instanceof ReconAbort)) throw e;
    // Origin problems (the target itself is out of scope, blocked, or invalid) are the caller's error, not a partial result.
    if (e.code === "OUT_OF_SCOPE" || e.code === "PLATFORM_BLOCKED" || e.code === "INVALID_REQUEST" || e.code === "ACTION_NOT_ALLOWED") throw e;
    if (!blockedByWaf) {
      aborted = { code: e.code, message: e.message };
      notTested.push(`the run stopped early (${e.code}): ${e.message}`);
    }
  }

  // --- assemble ------------------------------------------------------------------------------------------------
  const projects = new Map<string, SupabaseProjectReport & { keysRaw: { value: string; format: "sb_publishable" | "jwt"; fingerprint: string }[] }>();
  const project = (ref: string): SupabaseProjectReport & { keysRaw: { value: string; format: "sb_publishable" | "jwt"; fingerprint: string }[] } => {
    let p = projects.get(ref);
    if (p === undefined) {
      p = { ref, customDomainSuspected: false, scope: f.scopeOf(`https://${ref}.supabase.co/`), publishableKeys: [], pairing: [], refMismatch: false, keysRaw: [] };
      projects.set(ref, p);
    }
    return p;
  };
  for (const u of supUrls) project(u.hit.ref).url = u.hit.url;
  const secretClassKeys: Inventory["secretClassKeys"] = [];
  const seenSecret = new Set<string>();
  for (const k of keyHits) {
    const w = `${k.src.where}@${k.hit.offset}`;
    if (k.hit.info.class !== "publishable") {
      if (seenSecret.has(k.hit.value)) continue;
      seenSecret.add(k.hit.value);
      secretClassKeys.push({
        kind: k.hit.info.class === "user_token" ? "supabase_user_token" : k.hit.info.format === "sb_secret" ? "supabase_secret_key" : "supabase_service_role_jwt",
        length: k.hit.value.length,
        where: w,
      });
      continue;
    }
    let ref = k.hit.info.ref;
    let pairing: "claim" | "adjacent" | "only-project" = "claim";
    if (ref === undefined) {
      const near = supUrls.filter((u) => u.src.id === k.src.id && Math.abs(u.hit.offset - k.hit.offset) <= 600).sort((a, b) => Math.abs(a.hit.offset - k.hit.offset) - Math.abs(b.hit.offset - k.hit.offset))[0];
      if (near !== undefined) {
        ref = near.hit.ref;
        pairing = "adjacent";
      } else if (new Set(supUrls.map((u) => u.hit.ref)).size === 1) {
        ref = supUrls[0]!.hit.ref;
        pairing = "only-project";
      }
    }
    if (ref === undefined) {
      notTested.push(`a Supabase publishable key at ${w} could not be tied to a project URL`);
      continue;
    }
    const p = project(ref);
    const fp = fingerprint12(k.hit.value);
    if (p.keysRaw.some((x) => x.fingerprint === fp)) continue;
    const report: KeyReport = {
      format: k.hit.info.format,
      class: "publishable",
      ...(k.hit.info.role !== undefined ? { role: k.hit.info.role } : {}),
      fingerprint: fp,
      length: k.hit.value.length,
      ...(k.hit.info.expired !== undefined ? { expired: k.hit.info.expired } : {}),
      where: w,
    };
    p.publishableKeys.push(report);
    p.keysRaw.push({ value: k.hit.value, format: k.hit.info.format === "sb_publishable" ? "sb_publishable" : "jwt", fingerprint: fp });
    if (!p.pairing.includes(pairing)) p.pairing.push(pairing);
    if (pairing !== "claim" && k.hit.info.ref !== undefined && k.hit.info.ref !== ref) p.refMismatch = true;
  }
  for (const p of projects.values()) {
    if (p.url === undefined) p.customDomainSuspected = true;
    if (p.keysRaw.some((k) => k.format === "jwt") === false && p.pairing.length === 0) p.pairing.push("adjacent");
  }

  const firebase: FirebaseProjectReport[] = [];
  const handoffFirebase: Handoff["firebase"] = [];
  for (const fb of firebaseHits) {
    if (firebase.some((x) => x.projectId !== undefined && x.projectId === fb.hit.projectId)) continue;
    const host = fb.hit.authDomain ?? (fb.hit.projectId !== undefined ? `${fb.hit.projectId}.firebaseapp.com` : undefined);
    firebase.push({
      ...(fb.hit.projectId !== undefined ? { projectId: fb.hit.projectId } : {}),
      ...(fb.hit.authDomain !== undefined ? { authDomain: fb.hit.authDomain } : {}),
      ...(fb.hit.storageBucket !== undefined ? { storageBucket: fb.hit.storageBucket } : {}),
      ...(fb.hit.databaseURL !== undefined ? { databaseURL: fb.hit.databaseURL } : {}),
      hasApiKey: fb.hit.apiKey !== undefined,
      ...(fb.hit.apiKey !== undefined ? { apiKeyFingerprint: fingerprint12(fb.hit.apiKey) } : {}),
      where: `${fb.src.where}@${fb.hit.offset}`,
      scope: host !== undefined && /^[a-z0-9.-]{3,253}$/i.test(host) ? f.scopeOf(`https://${host}/`) : "invalid",
    });
    handoffFirebase.push({ ...(fb.hit.projectId !== undefined ? { projectId: fb.hit.projectId } : {}), ...(fb.hit.authDomain !== undefined ? { authDomain: fb.hit.authDomain } : {}), ...(fb.hit.storageBucket !== undefined ? { storageBucket: fb.hit.storageBucket } : {}), ...(fb.hit.databaseURL !== undefined ? { databaseURL: fb.hit.databaseURL } : {}) });
  }

  // API bases and other hosts the code names.
  const byOrigin = new Map<string, { paths: Set<string>; mentions: number; apiLike: boolean }>();
  for (const u of urlHits) {
    let pu: URL;
    try {
      pu = new URL(u.hit.url);
    } catch {
      continue;
    }
    const host = pu.hostname.toLowerCase();
    if (host.endsWith(".supabase.co") || host.endsWith("firebaseio.com") || host.endsWith("firebaseapp.com") || host.endsWith("firebasedatabase.app") || isNoise(host)) continue;
    const e = byOrigin.get(pu.origin) ?? { paths: new Set<string>(), mentions: 0, apiLike: false };
    e.mentions++;
    if (pu.pathname !== "/" && e.paths.size < 3) e.paths.add(pu.pathname.slice(0, 80));
    if (API_PATH.test(pu.pathname) || API_HOST.test(host)) e.apiLike = true;
    byOrigin.set(pu.origin, e);
  }
  const apis: ApiBaseReport[] = [...byOrigin.entries()]
    .filter(([, e]) => e.apiLike)
    .sort((a, b) => b[1].mentions - a[1].mentions)
    .slice(0, 20)
    .map(([o, e]) => ({ origin: o, samplePaths: [...e.paths], mentions: e.mentions, scope: f.scopeOf(`${o}/`) }));
  for (const [o, e] of byOrigin) {
    if (e.apiLike) continue;
    const h = new URL(o).hostname.toLowerCase();
    if (!h.includes(".") || h.length < 4) continue;
    if (externalHosts.size < 30) {
      const have = externalHosts.get(h);
      if (have !== undefined) have.mentions += e.mentions;
      else externalHosts.set(h, { scope: f.scopeOf(`${o}/`), mentions: e.mentions });
    }
  }

  const hasFirebase = firebase.length > 0 || markers.has("firebase-sdk");
  const mergedBy = (o: Origin): MergedResource[] => mergeResources(resourceHits[o]).filter((r) => hasFirebase || (r.kind !== "firestore_collection" && r.kind !== "firebase_storage_path"));
  const combined = new Map<string, ResourceReport>();
  for (const o of ["bundle", "page", "source-map"] as const) {
    for (const r of mergedBy(o)) {
      const key = `${r.kind}\u0000${r.schema ?? ""}\u0000${r.name}`;
      const have = combined.get(key);
      if (have === undefined) combined.set(key, { ...r, origins: [o] });
      else {
        have.mentions += r.mentions;
        have.ops = [...new Set([...have.ops, ...r.ops])].sort();
        have.via = [...new Set([...have.via, ...r.via])].sort();
        have.origins.push(o);
      }
    }
  }
  const resources = [...combined.values()].sort((a, b) => (a.kind === b.kind ? a.name.localeCompare(b.name) : a.kind.localeCompare(b.kind)));
  if (hasFirebase === false && [...resourceHits.bundle, ...resourceHits["source-map"]].some((h) => h.kind === "firestore_collection")) notTested.push("collection-style calls were seen but no Firebase config or SDK was found, so they were not listed as Firestore collections");

  const stack = fingerprint({
    host: target.hostname,
    headers: pageHeaders,
    html: pageHtml,
    scriptUrls,
    markers,
    facts: { supabaseConfig: projects.size > 0, firebaseConfig: firebase.length > 0, otherApis: apis.length + (apiPathCount.size > 0 ? 1 : 0) },
  });

  const thirdPartyKeys = [...thirdParty.values()].map(({ value: _value, ...r }) => r).sort((a, b) => (a.provider === b.provider ? a.kind.localeCompare(b.kind) : a.provider.localeCompare(b.provider)));

  notTested.push("everything behind a login: recon never signs in or creates an account");
  notTested.push("the backend hosts it found (Supabase, Firebase, APIs): recon sends them nothing; the anonymous-access section does, for hosts the scope declares");
  if (fetched.length === 0 && aborted === undefined) notTested.push("no script file was read, so names, routes and keys in the application's code are not covered");

  const pages = [...routeVia.entries()].map(([path, via]) => ({ path, via: [...via].sort() })).sort((a, b) => a.path.localeCompare(b.path));
  const raw: Inventory = {
    schema: 1,
    tool: `stranger-test ${VERSION}`,
    target: { url: `${origin}${target.pathname}`, host: target.host },
    startedAt: new Date(startedAt).toISOString(),
    finishedAt: new Date(now()).toISOString(),
    complete: aborted === undefined && !blockedByWaf,
    ...(blockedByWaf ? { blockedByWaf: true } : {}),
    ...(blockedReason !== undefined ? { blockedReason } : {}),
    ...(aborted !== undefined ? { aborted } : {}),
    requests: { attempted: f.spent, cap: f.cap, skipped: requestsSkipped() },
    page,
    stack,
    backends: {
      supabase: [...projects.values()].map(({ keysRaw: _k, ...p }) => p),
      firebase,
      apis,
    },
    thirdPartyKeys,
    secretClassKeys,
    otherJwtCount: otherJwts,
    scripts: {
      fetched: fetched.map((s) => ({ path: s.path, bytes: s.bytes })),
      notFetched: [...notFetched.entries()].map(([reason, count]) => ({ reason, count })),
      externalHosts: [...externalHosts.entries()].map(([host, e]) => ({ host, scope: e.scope, mentions: e.mentions })).sort((a, b) => b.mentions - a.mentions).slice(0, 30),
    },
    sourceMaps,
    routes: {
      pages: pages.slice(0, 300),
      apiPaths: [...apiPathCount.entries()].map(([path, mentions]) => ({ path, mentions })).sort((a, b) => a.path.localeCompare(b.path)).slice(0, 200),
      serverActions: [...actions.values()].slice(0, 100).map((a) => ({ idPrefix: a.id.slice(0, 12), ...(a.name !== undefined ? { name: a.name } : {}) })),
      graphql,
      robotsDisallow,
      sitemap,
    },
    resources,
    exposure,
    notTested,
  };

  const handoff: Handoff = {
    supabase: [...projects.values()].filter((p) => p.keysRaw.length > 0).map((p) => ({ ref: p.ref, url: p.url ?? `https://${p.ref}.supabase.co`, keys: p.keysRaw, scope: p.scope })),
    firebase: handoffFirebase,
    apiBases: apis.map((a) => a.origin),
  };
  return { inventory: sanitizeInventory(raw, redactor, [...allKeyValues]), handoff };
}

// --- Exposure probes --------------------------------------------------------------------------------------------

async function probeExposure(f: Fetcher, origin: string, nonce: string, out: ExposureResult[], notTested: string[]): Promise<void> {
  // How does this host answer a path that cannot exist? Three shapes: a plain name, a .zip, and a dotfile.
  const baselines: Answer[] = [];
  let n = 0;
  for (const p of baselinePaths(nonce)) {
    const r = await f.get(`${origin}${p}`, `recon.base.${++n}`);
    if (r.ok) baselines.push(answerOf(r.got.status, r.got.headers, r.got.body));
  }
  const fallback = baselines.some((b) => b.status === 200);
  if (baselines.length === 0) notTested.push("the host's answer to a path that does not exist could not be learned, so exposed-file answers cannot be told from fallback pages; results below are inconclusive where it matters");

  const result = (p: ExposureProbe, r: Partial<ExposureResult> & Pick<ExposureResult, "status" | "verified" | "reason">): ExposureResult => ({ path: p.path, kind: p.kind, httpStatus: null, contentType: "", bytes: null, ...r });
  let done = 0;
  for (const p of EXPOSURE_PROBES) {
    if (f.remaining() < 1) break;
    const url = `${origin}${p.path}`;
    const head = await f.get(url, `recon.exp.${++done}`, { method: "HEAD" });
    if (!head.ok) {
      out.push(result(p, { status: "inconclusive", verified: "none", reason: `not requested (${head.why})` }));
      continue;
    }
    let status = head.got.status;
    let headers = head.got.headers;
    let body: string | null = null;
    let a = answerOf(status, headers, null);
    if ((status === 405 || status === 501) && f.remaining() >= 1) {
      const g = await f.get(url, `recon.exp.${done}.get`);
      if (!g.ok) {
        out.push(result(p, { status: "inconclusive", verified: "none", httpStatus: status, reason: `HEAD is not supported and the GET was not requested (${g.why})` }));
        continue;
      }
      status = g.got.status;
      headers = g.got.headers;
      body = g.got.body;
      a = answerOf(status, headers, body);
    }
    const base = { httpStatus: status, contentType: a.contentType, bytes: a.bytes };
    if (status !== 200) {
      out.push(result(p, { ...base, status: "not_exposed", verified: "none", reason: status >= 300 && status < 400 ? "redirected" : `http ${status}` }));
      continue;
    }
    const expectsHtml = expectsHtmlPage(p.kind);
    if (fallback && isFallback(a, baselines)) {
      out.push(result(p, { ...base, status: "not_exposed", verified: "none", reason: "answers exactly like a path that does not exist (the host serves its home page for every path)" }));
      continue;
    }
    if (!expectsHtml && isHtml(a.contentType, body)) {
      out.push(result(p, { ...base, status: "not_exposed", verified: "none", reason: "answered with a web page, not the file" }));
      continue;
    }
    if (p.mode === "binary") {
      out.push(headSaysBinary(p.kind, a)
        ? result(p, { ...base, status: "likely", verified: "headers", reason: "status 200 with a file content type that differs from a made-up path; the file was not downloaded", detail: p.kind === "ds_store" ? "macOS folder metadata (lists file names)" : "archive (source or data backup)" })
        : result(p, { ...base, status: "not_exposed", verified: "none", reason: `content type ${a.contentType === "" ? "(none)" : a.contentType} is not a ${p.kind === "ds_store" ? "metadata" : "archive"} file` }));
      continue;
    }
    if (body === null) {
      if (a.bytes !== null && a.bytes > p.maxRead) {
        out.push(result(p, { ...base, status: "likely", verified: "headers", reason: `status 200, ${a.bytes} bytes, content type ${a.contentType || "(none)"}; too large to check without downloading it, so it was not` }));
        continue;
      }
      if (f.remaining() < 1) {
        out.push(result(p, { ...base, status: "inconclusive", verified: "none", reason: "request cap reached before the content could be checked" }));
        continue;
      }
      const g = await f.get(url, `recon.exp.${done}.get`);
      if (!g.ok || g.got.status !== 200) {
        out.push(result(p, { ...base, status: "inconclusive", verified: "none", reason: g.ok ? `HEAD said 200, GET said ${g.got.status}` : `the GET was not requested (${g.why})` }));
        continue;
      }
      body = g.got.body;
      a = answerOf(g.got.status, g.got.headers, body);
      if (fallback && isFallback(a, baselines)) {
        out.push(result(p, { ...base, status: "not_exposed", verified: "none", reason: "the body is identical to what a path that does not exist returns" }));
        continue;
      }
    }
    const v = verifyContent(p, a.contentType, body);
    // The body is dropped here: only its verdict, names and counts go on.
    out.push(v === null
      ? result(p, { ...base, bytes: a.bytes, status: "not_exposed", verified: "none", reason: "status 200 but the content is not what that path should hold" })
      : result(p, { ...base, bytes: a.bytes, status: "exposed", verified: "content", reason: "the content has the shape of the file", detail: v.detail, ...(v.names !== undefined ? { names: v.names } : {}), ...(v.counts !== undefined ? { counts: v.counts } : {}) }));
  }
  if (done < EXPOSURE_PROBES.length) notTested.push(`${EXPOSURE_PROBES.length - done} of ${EXPOSURE_PROBES.length} exposed-file probes were not run (request cap)`);
}
