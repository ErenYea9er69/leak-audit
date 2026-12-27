// Browser crawler adapter (Playwright optional runtime).
// When Playwright is installed, renders the SPA, clicks safe same-origin links, and captures real
// fetch/XHR/GraphQL/WebSocket/storage/AI/MCP requests plus outbound third-party vendor payload keys.
// Values (tokens, cookies, PII) are never returned — only URLs, methods, and JSON/query field names.

export interface CapturedBrowserRequest {
  url: string;
  method: string;
  resourceType: string;
  /** Query parameter names only (never values). */
  queryKeys: string[];
  /** Top-level/nested JSON body field names only (never values). */
  bodyKeys: string[];
  /** Whether request sent an Authorization header or Cookie header (booleans only). */
  hasAuthHeader: boolean;
  hasCookie: boolean;
}

export interface BrowserCrawlResult {
  available: boolean;
  reason?: string;
  visitedUrls: string[];
  requests: CapturedBrowserRequest[];
  apiRoutes: string[];
  graphqlEndpoints: string[];
  aiEndpoints: string[];
  mcpEndpoints: string[];
  storageUrls: string[];
  wsUrls: string[];
}

const API_PATH_RE = /\/(?:api|rest|v\d+|trpc|rpc)\b/i;
const GRAPHQL_RE = /\/graphql\b/i;
const AI_ENDPOINT_RE = /\/(?:api\/)?(?:chat|ai|llm|agent|complete|completions|generate|assistant|responses)\b/i;
const MCP_ENDPOINT_RE = /\/(?:mcp|sse|\.well-known\/oauth-authorization-server)\b/i;
const STORAGE_URL_RE = /(?:supabase\.co\/storage\/v1|firebasestorage\.googleapis\.com|\.s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com|storage\.googleapis\.com|\.blob\.core\.windows\.net|\.r2\.cloudflarestorage\.com)/i;

export function extractKeysFromJsonText(text: string | null | undefined, maxKeys = 50): string[] {
  if (!text) return [];
  const keys = new Set<string>();
  const walk = (v: unknown, depth: number): void => {
    if (depth > 3 || keys.size >= maxKeys || typeof v !== "object" || v === null) return;
    if (Array.isArray(v)) {
      if (v.length > 0) walk(v[0], depth + 1);
      return;
    }
    for (const [k, child] of Object.entries(v as Record<string, unknown>)) {
      if (keys.size >= maxKeys) break;
      if (/^[A-Za-z0-9_.-]{1,64}$/.test(k)) keys.add(k);
      if (typeof child === "object" && child !== null) walk(child, depth + 1);
    }
  };
  try {
    walk(JSON.parse(text), 0);
  } catch {
    // Try URL-encoded key=value pairs without returning values
    for (const part of text.split("&")) {
      const idx = part.indexOf("=");
      if (idx > 0 && keys.size < maxKeys) {
        const k = decodeURIComponent(part.slice(0, idx)).trim();
        if (/^[A-Za-z0-9_.-]{1,64}$/.test(k)) keys.add(k);
      }
    }
  }
  return [...keys];
}

export function extractQueryKeys(rawUrl: string): string[] {
  try {
    const u = new URL(rawUrl);
    return [...new Set([...u.searchParams.keys()].filter((k) => /^[A-Za-z0-9_.-]{1,64}$/.test(k)))].slice(0, 40);
  } catch {
    return [];
  }
}

export function classifyCapturedRequests(requests: readonly CapturedBrowserRequest[]): Pick<
  BrowserCrawlResult,
  "apiRoutes" | "graphqlEndpoints" | "aiEndpoints" | "mcpEndpoints" | "storageUrls" | "wsUrls"
> {
  const apiRoutes = new Set<string>();
  const graphqlEndpoints = new Set<string>();
  const aiEndpoints = new Set<string>();
  const mcpEndpoints = new Set<string>();
  const storageUrls = new Set<string>();
  const wsUrls = new Set<string>();

  for (const r of requests) {
    let clean = r.url;
    try {
      const u = new URL(r.url);
      clean = `${u.origin}${u.pathname}`;
      if (u.protocol === "ws:" || u.protocol === "wss:") {
        wsUrls.add(clean);
        continue;
      }
    } catch {
      continue;
    }
    if (STORAGE_URL_RE.test(clean)) storageUrls.add(clean);
    if (GRAPHQL_RE.test(clean)) graphqlEndpoints.add(clean);
    if (MCP_ENDPOINT_RE.test(clean)) mcpEndpoints.add(clean);
    if (AI_ENDPOINT_RE.test(clean)) aiEndpoints.add(clean);
    if (API_PATH_RE.test(clean) || r.resourceType === "fetch" || r.resourceType === "xhr") apiRoutes.add(clean);
  }

  return {
    apiRoutes: [...apiRoutes].sort(),
    graphqlEndpoints: [...graphqlEndpoints].sort(),
    aiEndpoints: [...aiEndpoints].sort(),
    mcpEndpoints: [...mcpEndpoints].sort(),
    storageUrls: [...storageUrls].sort(),
    wsUrls: [...wsUrls].sort(),
  };
}

export interface BrowserCrawlOptions {
  startUrl: string;
  maxPages?: number;
  timeoutMs?: number;
  /** Optional injected Playwright module loader for testing. */
  loadPlaywright?: () => Promise<{ chromium: { launch: (opts: { headless: boolean }) => Promise<unknown> } }>;
}

interface PwRequest {
  url(): string;
  method(): string;
  resourceType(): string;
  postData(): string | null;
  headers(): Record<string, string>;
}

interface PwPage {
  on(event: "request", handler: (req: PwRequest) => void): void;
  goto(url: string, opts: { waitUntil: string; timeout: number }): Promise<unknown>;
  evaluate<T>(fn: () => T): Promise<T>;
  close(): Promise<void>;
}

interface PwBrowser {
  newPage(): Promise<PwPage>;
  close(): Promise<void>;
}

export async function crawlWithBrowser(opts: BrowserCrawlOptions): Promise<BrowserCrawlResult> {
  const maxPages = Math.min(Math.max(opts.maxPages ?? 5, 1), 20);
  const timeoutMs = opts.timeoutMs ?? 12_000;

  let pw: { chromium: { launch: (o: { headless: boolean }) => Promise<unknown> } };
  try {
    const modName = "playwright";
    pw = opts.loadPlaywright
      ? await opts.loadPlaywright()
      : (await import(modName)) as { chromium: { launch: (o: { headless: boolean }) => Promise<unknown> } };
  } catch {
    return {
      available: false,
      reason: "Playwright is not installed in this environment (run `npm i -D playwright && npx playwright install chromium` to enable rendered SPA crawling).",
      visitedUrls: [],
      requests: [],
      apiRoutes: [],
      graphqlEndpoints: [],
      aiEndpoints: [],
      mcpEndpoints: [],
      storageUrls: [],
      wsUrls: [],
    };
  }

  let origin: string;
  try {
    const u = new URL(opts.startUrl);
    if (u.protocol !== "https:") throw new Error("https only");
    origin = u.origin;
  } catch {
    return {
      available: false,
      reason: `Invalid start URL for browser crawl: ${opts.startUrl}`,
      visitedUrls: [],
      requests: [],
      apiRoutes: [],
      graphqlEndpoints: [],
      aiEndpoints: [],
      mcpEndpoints: [],
      storageUrls: [],
      wsUrls: [],
    };
  }

  const browser = (await pw.chromium.launch({ headless: true })) as PwBrowser;
  const visited = new Set<string>();
  const queue: string[] = [opts.startUrl];
  const requests: CapturedBrowserRequest[] = [];

  try {
    const page = await browser.newPage();
    page.on("request", (req) => {
      const headers = req.headers();
      requests.push({
        url: req.url(),
        method: req.method().toUpperCase(),
        resourceType: req.resourceType(),
        queryKeys: extractQueryKeys(req.url()),
        bodyKeys: extractKeysFromJsonText(req.postData()),
        hasAuthHeader: Boolean(headers["authorization"]),
        hasCookie: Boolean(headers["cookie"]),
      });
    });

    while (queue.length > 0 && visited.size < maxPages) {
      const next = queue.shift()!;
      if (visited.has(next)) continue;
      visited.add(next);
      try {
        await page.goto(next, { waitUntil: "networkidle", timeout: timeoutMs });
        const links = await page.evaluate<string[]>(() =>
          Array.from(document.querySelectorAll("a[href]"))
            .map((a) => (a as HTMLAnchorElement).href)
            .slice(0, 30),
        );
        for (const href of links) {
          try {
            const u = new URL(href);
            if (u.origin === origin && u.protocol === "https:" && !visited.has(u.href) && !queue.includes(u.href)) {
              queue.push(u.href);
            }
          } catch {
            // ignore malformed href
          }
        }
      } catch {
        // continue visiting remaining pages
      }
    }
    await page.close();
  } finally {
    await browser.close();
  }

  return {
    available: true,
    visitedUrls: [...visited],
    requests,
    ...classifyCapturedRequests(requests),
  };
}
