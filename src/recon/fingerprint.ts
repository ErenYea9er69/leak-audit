import { decodeEntities, scanTags } from "./html.js";

// Stack fingerprint: names the framework, bundler, builder, host and backend from what a stranger can see (response
// headers, the page, the script paths and what the bundles contain). Every detection carries the evidence that produced
// it and a confidence. A detection is a reading of public signals, not a proof: a builder's template can be edited, a
// header can be set by anyone. Pure function; no traffic.

export type Confidence = "high" | "medium" | "low";
export type DetectionCategory = "framework" | "bundler" | "builder" | "host" | "server" | "backend";

export interface Detection {
  category: DetectionCategory;
  name: string;
  confidence: Confidence;
  /** Short statements of what was seen. They name signals, never secrets. */
  evidence: string[];
}

export interface FingerprintInput {
  /** Hostname of the page that was fetched. */
  host: string;
  /** Response headers of that page, names in lowercase. */
  headers: Readonly<Record<string, string>>;
  /** The page, when the response was HTML. */
  html: string | null;
  /** Every script and modulepreload URL the page references, resolved. */
  scriptUrls: readonly string[];
  /** What bundles and the page prove (see extract.ts markers). */
  markers: ReadonlySet<string>;
  facts: {
    supabaseConfig: boolean;
    firebaseConfig: boolean;
    /** Number of API-looking endpoints found that are not Supabase or Firebase. */
    otherApis: number;
  };
}

class Collector {
  private readonly map = new Map<string, Detection>();
  add(category: DetectionCategory, name: string, confidence: Confidence, evidence: string): void {
    const key = `${category}\u0000${name}`;
    const have = this.map.get(key);
    const rank = { low: 0, medium: 1, high: 2 } as const;
    if (have === undefined) this.map.set(key, { category, name, confidence, evidence: [evidence] });
    else {
      if (!have.evidence.includes(evidence)) have.evidence.push(evidence);
      if (rank[confidence] > rank[have.confidence]) have.confidence = confidence;
    }
  }
  upgrade(category: DetectionCategory, name: string, to: Confidence): void {
    const d = this.map.get(`${category}\u0000${name}`);
    if (d !== undefined) d.confidence = to;
  }
  result(): Detection[] {
    const order: DetectionCategory[] = ["builder", "framework", "bundler", "host", "server", "backend"];
    const rank = { high: 0, medium: 1, low: 2 } as const;
    return [...this.map.values()].sort((a, b) => order.indexOf(a.category) - order.indexOf(b.category) || rank[a.confidence] - rank[b.confidence] || a.name.localeCompare(b.name));
  }
}

const HOST_SUFFIXES: readonly [string, string][] = [
  [".vercel.app", "Vercel"],
  [".netlify.app", "Netlify"],
  [".pages.dev", "Cloudflare Pages"],
  [".github.io", "GitHub Pages"],
  [".onrender.com", "Render"],
  [".fly.dev", "Fly.io"],
  [".herokuapp.com", "Heroku"],
  [".web.app", "Firebase Hosting"],
  [".firebaseapp.com", "Firebase Hosting"],
  [".lovable.app", "Lovable hosting"],
  [".lovableproject.com", "Lovable hosting"],
  [".bolt.host", "Bolt hosting"],
];

const metaValue = (tags: ReturnType<typeof scanTags>, attr: "name" | "property", key: string): string[] =>
  tags.filter((t) => t.name === "meta" && t.attrs[attr]?.toLowerCase() === key).map((t) => decodeEntities(t.attrs["content"] ?? ""));

/** First product token of a Server header, without its version: "nginx/1.18.0 (Ubuntu)" gives "nginx". */
const serverProduct = (v: string): string => (/^[A-Za-z][A-Za-z0-9._-]{0,40}/.exec(v)?.[0] ?? "").toLowerCase();

export function fingerprint(input: FingerprintInput): Detection[] {
  const c = new Collector();
  const h = input.headers;
  const host = input.host.toLowerCase();
  const tags = input.html !== null ? scanTags(input.html, new Set(["script", "link", "meta"])) : [];

  // --- Hosting: hostname first, then headers -----------------------------------------------------------------
  for (const [suffix, name] of HOST_SUFFIXES) if (host.endsWith(suffix)) c.add("host", name, "high", `hostname ends with ${suffix}`);
  const server = h["server"] ?? "";
  const product = serverProduct(server);
  if (h["x-vercel-id"] !== undefined || product === "vercel") c.add("host", "Vercel", "high", h["x-vercel-id"] !== undefined ? "header x-vercel-id" : "header server: Vercel");
  if (h["x-nf-request-id"] !== undefined || product === "netlify") c.add("host", "Netlify", "high", h["x-nf-request-id"] !== undefined ? "header x-nf-request-id" : "header server: Netlify");
  if (h["cf-ray"] !== undefined || product === "cloudflare") c.add("host", "Cloudflare", "medium", h["cf-ray"] !== undefined ? "header cf-ray" : "header server: cloudflare");
  if (h["x-amz-cf-id"] !== undefined || /cloudfront/i.test(h["via"] ?? "")) c.add("host", "AWS CloudFront", "high", "header x-amz-cf-id or via: CloudFront");
  if (product === "amazons3") c.add("host", "AWS S3", "high", "header server: AmazonS3");
  if (h["x-github-request-id"] !== undefined) c.add("host", "GitHub Pages", "high", "header x-github-request-id");
  if (h["fly-request-id"] !== undefined) c.add("host", "Fly.io", "high", "header fly-request-id");
  if (h["x-render-origin-server"] !== undefined) c.add("host", "Render", "high", "header x-render-origin-server");
  if (product !== "" && !["vercel", "netlify", "cloudflare", "amazons3", "github.com", "fly"].includes(product)) c.add("server", product, "medium", `header server: ${server.slice(0, 60)}`);
  const powered = h["x-powered-by"] ?? "";
  if (powered !== "" && !/next\.js/i.test(powered)) c.add("server", powered.slice(0, 40), "medium", "header x-powered-by");

  // --- Frameworks --------------------------------------------------------------------------------------------
  if (/next\.js/i.test(powered)) c.add("framework", "Next.js", "high", "header x-powered-by: Next.js");
  for (const k of Object.keys(h)) if (k.startsWith("x-nextjs-")) c.add("framework", "Next.js", "high", `header ${k}`);
  if (input.scriptUrls.some((u) => u.includes("/_next/static/"))) c.add("framework", "Next.js", "high", "script path /_next/static/");
  if (input.html !== null && input.html.includes("__NEXT_DATA__")) c.add("framework", "Next.js", "high", "page contains __NEXT_DATA__ (pages router)");
  if (input.html !== null && input.html.includes("self.__next_f")) c.add("framework", "Next.js", "high", "page contains self.__next_f (app router)");
  if (input.markers.has("next")) c.add("framework", "Next.js", "medium", "bundle names Next.js internals");

  if (input.markers.has("react") || (input.html !== null && input.html.includes("data-reactroot"))) c.add("framework", "React", "high", "bundle contains React's element marker");

  // --- Bundlers ----------------------------------------------------------------------------------------------
  if (input.markers.has("vite-dev")) c.add("bundler", "Vite (dev server)", "high", "bundle references /@vite/client: a development server is answering");
  if (input.markers.has("vite")) c.add("bundler", "Vite", "high", "bundle contains Vite's preload helper");
  const viteEntry = input.scriptUrls.some((u) => /\/assets\/[A-Za-z0-9_.-]{1,80}-[A-Za-z0-9_-]{8}\.js(?:$|\?)/.test(u));
  const moduleCrossorigin = tags.some((t) => t.name === "script" && t.attrs["type"] === "module" && t.attrs["crossorigin"] !== undefined && t.attrs["src"] !== undefined);
  if (viteEntry && moduleCrossorigin) c.add("bundler", "Vite", "medium", "module script /assets/<name>-<hash>.js with crossorigin");
  if (input.scriptUrls.some((u) => /\/static\/js\/main\.[0-9a-f]{8}\.js/.test(u))) c.add("bundler", "Create React App (webpack)", "medium", "script path /static/js/main.<hash>.js");
  if (input.markers.has("webpack") && !input.markers.has("next")) c.add("bundler", "webpack", "medium", "bundle contains webpack's chunk loader");

  // --- Builders ----------------------------------------------------------------------------------------------
  const lovable: string[] = [];
  let lovableStrong = false;
  if (input.scriptUrls.some((u) => /\/\/cdn\.gpteng\.co\//i.test(u))) {
    lovable.push("script cdn.gpteng.co/gptengineer.js (Lovable's editor hook, from when it was GPT Engineer)");
    lovableStrong = true;
  }
  if (host.endsWith(".lovable.app") || host.endsWith(".lovableproject.com")) {
    lovable.push("hostname is a Lovable domain");
    lovableStrong = true;
  }
  if (metaValue(tags, "name", "twitter:site").some((v) => /^@lovable_dev$/i.test(v.trim()))) lovable.push("meta twitter:site @lovable_dev");
  if (metaValue(tags, "name", "author").some((v) => /^lovable$/i.test(v.trim()))) lovable.push("meta author Lovable");
  if (metaValue(tags, "name", "description").some((v) => /lovable generated project/i.test(v))) lovable.push('meta description "Lovable Generated Project"');
  if ([...metaValue(tags, "property", "og:image"), ...metaValue(tags, "name", "twitter:image")].some((v) => /lovable\.(?:dev|app)\b/i.test(v))) lovable.push("social image on a Lovable domain");
  const canon = [...tags.filter((t) => t.name === "link" && t.attrs["rel"]?.toLowerCase() === "canonical").map((t) => t.attrs["href"] ?? ""), ...metaValue(tags, "property", "og:url")];
  if (canon.some((v) => /^https?:\/\/[^/]*\.(?:lovable\.app|lovableproject\.com)(?:[/?#]|$)/i.test(v))) lovable.push("canonical or og:url on a Lovable domain");
  for (const e of lovable) c.add("builder", "Lovable", lovableStrong || lovable.length >= 2 ? "high" : "medium", e);
  if (host.endsWith(".bolt.host")) c.add("builder", "Bolt", "high", "hostname is a bolt.host domain");

  // --- Backends ----------------------------------------------------------------------------------------------
  if (input.facts.supabaseConfig) c.add("backend", "Supabase", "high", "a Supabase project URL or key is in the public code");
  else if (input.markers.has("supabase-js")) c.add("backend", "Supabase", "medium", "bundle contains the supabase-js client");
  else if (input.markers.has("supabase-rest") || input.markers.has("supabase-auth") || input.markers.has("supabase-storage")) c.add("backend", "Supabase", "low", "bundle contains Supabase-style API paths (/rest/v1, /auth/v1, /storage/v1)");
  if (input.facts.firebaseConfig) c.add("backend", "Firebase", "high", "a Firebase config object is in the public code");
  else if (input.markers.has("firebase-sdk")) c.add("backend", "Firebase", "medium", "bundle contains the Firebase SDK");
  if (input.markers.has("graphql")) c.add("backend", "GraphQL API", "low", "bundle names /graphql or __typename");
  if (input.facts.otherApis > 0) c.add("backend", "custom API", input.facts.supabaseConfig || input.facts.firebaseConfig ? "medium" : "high", `${input.facts.otherApis} API-looking endpoint(s) in the public code`);

  return c.result();
}
