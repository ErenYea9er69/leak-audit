import type { DnsSnapshot } from "../dns/types.js";
import type { Inventory } from "../recon/inventory.js";

export type DeploymentEnvironment = "production" | "staging" | "preview" | "development" | "unknown";
export type DetectionConfidence = "confirmed" | "probable" | "unknown";
export type ProviderCategory = "hosting" | "backend" | "database" | "auth" | "storage" | "external_service";

export interface DetectionEvidence {
  source: "hostname" | "http_header" | "html" | "script_url" | "inventory" | "dns" | "package_json" | "lockfile" | "source" | "config" | "env_var_name";
  indicator: string;
}

export interface ProviderDetection {
  name: string;
  id: string;
  category: ProviderCategory;
  confidence: Exclude<DetectionConfidence, "unknown">;
  evidence: DetectionEvidence[];
}

export interface RecommendedCheck {
  id: string;
  category: ProviderCategory | "general";
  provider: string;
  tool: string;
  reason: string;
}

export interface SkippedProviderCheck {
  provider: string;
  category: ProviderCategory;
  reason: string;
}

export interface StackDetectionInput {
  targetUrl: string;
  headers?: Readonly<Record<string, string>>;
  html?: string | null;
  scriptUrls?: readonly string[];
  inventory?: Inventory;
  dnsSnapshot?: DnsSnapshot;
  packageJsons?: readonly { name: string; content: string }[];
  lockfiles?: readonly { name: string; content: string }[];
  sourceFiles?: readonly { name: string; content: string }[];
  configFiles?: readonly { name: string; content: string }[];
  /** Environment variable NAMES only — values are never accepted or stored. */
  envVarNames?: readonly string[];
}

export interface StackDetectionReport {
  schema: 1;
  targetOrigin: string;
  deploymentEnvironment: {
    value: DeploymentEnvironment;
    confidence: DetectionConfidence;
    evidence: DetectionEvidence[];
  };
  hosting: ProviderDetection[];
  backend: ProviderDetection[];
  database: ProviderDetection[];
  auth: ProviderDetection[];
  storage: ProviderDetection[];
  externalServices: ProviderDetection[];
  unknownCategories: ProviderCategory[];
  recommendedChecks: RecommendedCheck[];
  skippedProviderChecks: SkippedProviderCheck[];
  limitations: string[];
}

function canonicalProviderId(rawName: string): string {
  const n = rawName.toLowerCase();
  if (n === "next.js" || n === "nextjs") return "nextjs";
  if (n === "node.js" || n === "nodejs") return "nodejs";
  return n.replace(/[^a-z0-9]+/g, "_").replace(/^_|_$/g, "");
}

class DetectionCollector {
  private readonly items = new Map<string, ProviderDetection>();

  add(category: ProviderCategory, id: string, name: string, confidence: Exclude<DetectionConfidence, "unknown">, evidence: DetectionEvidence): void {
    const key = `${category}:${id}`;
    const existing = this.items.get(key);
    if (!existing) {
      this.items.set(key, { id, name, category, confidence, evidence: [evidence] });
      return;
    }
    if (!existing.evidence.some((e) => e.source === evidence.source && e.indicator === evidence.indicator)) {
      existing.evidence.push(evidence);
    }
    if (confidence === "confirmed" && existing.confidence !== "confirmed") {
      existing.confidence = "confirmed";
    }
  }

  byCategory(category: ProviderCategory): ProviderDetection[] {
    const rank = { confirmed: 0, probable: 1 } as const;
    return [...this.items.values()]
      .filter((d) => d.category === category)
      .sort((a, b) => rank[a.confidence] - rank[b.confidence] || a.name.localeCompare(b.name));
  }

  has(id: string): boolean {
    for (const item of this.items.values()) {
      if (item.id === id) return true;
    }
    return false;
  }
}

function sanitizeEnvName(raw: string): string | null {
  const key = raw.trim().split("=")[0]?.trim() ?? "";
  return /^[A-Z][A-Z0-9_]{1,80}$/.test(key) ? key : null;
}

function collectDependencyNames(
  packageJsons: readonly { name: string; content: string }[],
  lockfiles: readonly { name: string; content: string }[],
): Map<string, "package_json" | "lockfile"> {
  const deps = new Map<string, "package_json" | "lockfile">();
  for (const pkg of packageJsons) {
    try {
      const parsed = JSON.parse(pkg.content) as {
        dependencies?: Record<string, string>;
        devDependencies?: Record<string, string>;
        peerDependencies?: Record<string, string>;
      };
      for (const bucket of [parsed.dependencies, parsed.devDependencies, parsed.peerDependencies]) {
        if (!bucket) continue;
        for (const name of Object.keys(bucket)) deps.set(name.toLowerCase(), "package_json");
      }
    } catch {
      // Ignore malformed package.json safely.
    }
  }
  for (const lf of lockfiles) {
    try {
      const parsed = JSON.parse(lf.content) as { packages?: Record<string, unknown> };
      for (const key of Object.keys(parsed.packages ?? {})) {
        const idx = key.lastIndexOf("node_modules/");
        if (idx >= 0) deps.set(key.slice(idx + "node_modules/".length).toLowerCase(), "lockfile");
      }
    } catch {
      // Ignore malformed lockfile safely.
    }
  }
  return deps;
}

function detectDeploymentEnvironment(
  host: string,
  headers: Readonly<Record<string, string>>,
  html: string,
  envNames: ReadonlySet<string>,
  configText: string,
): StackDetectionReport["deploymentEnvironment"] {
  const evidence: DetectionEvidence[] = [];
  const lowerHost = host.toLowerCase();

  if (/(?:^|[.-])(localhost|127\.0\.0\.1|dev|development|local)(?:[.-]|$)/.test(lowerHost)) {
    evidence.push({ source: "hostname", indicator: `hostname matches development pattern (${lowerHost})` });
    return { value: "development", confidence: "confirmed", evidence };
  }
  if (/(?:^|[.-])(preview|pr-\d+|canary|branch)(?:[.-]|$)/.test(lowerHost) || /-git-[a-z0-9-]+-[a-z0-9]+\.vercel\.app$/i.test(lowerHost)) {
    evidence.push({ source: "hostname", indicator: "hostname matches preview deployment pattern" });
    return { value: "preview", confidence: "confirmed", evidence };
  }
  if (/(?:^|[.-])(staging|stage|stg|uat|qa|sandbox)(?:[.-]|$)/.test(lowerHost)) {
    evidence.push({ source: "hostname", indicator: "hostname matches staging pattern" });
    return { value: "staging", confidence: "confirmed", evidence };
  }
  if (headers["x-vercel-env"]) {
    const v = headers["x-vercel-env"].toLowerCase();
    if (v === "production" || v === "preview" || v === "development") {
      evidence.push({ source: "http_header", indicator: `x-vercel-env: ${v}` });
      return { value: v, confidence: "confirmed", evidence };
    }
  }
  if (headers["x-robots-tag"] && /noindex/i.test(headers["x-robots-tag"]) && /\.vercel\.app$|\.netlify\.app$|\.pages\.dev$/i.test(lowerHost)) {
    evidence.push({ source: "http_header", indicator: "x-robots-tag: noindex on PaaS deployment domain" });
    return { value: "preview", confidence: "probable", evidence };
  }
  if (/\bNODE_ENV["'\s:=]+development\b/i.test(configText) || html.includes("/@vite/client")) {
    evidence.push({ source: html.includes("/@vite/client") ? "html" : "config", indicator: "development runtime indicator present" });
    return { value: "development", confidence: "confirmed", evidence };
  }
  if (/\b(?:VERCEL_ENV|APP_ENV|NODE_ENV)["'\s:=]+staging\b/i.test(configText)) {
    evidence.push({ source: "config", indicator: "staging environment setting found in supplied config" });
    return { value: "staging", confidence: "confirmed", evidence };
  }
  if (/\b(?:VERCEL_ENV|APP_ENV|NODE_ENV)["'\s:=]+production\b/i.test(configText)) {
    evidence.push({ source: "config", indicator: "production environment setting found in supplied config" });
    return { value: "production", confidence: "confirmed", evidence };
  }
  if (headers["x-vercel-id"] !== undefined && headers["x-vercel-cache"] !== undefined && !/noindex/i.test(headers["x-robots-tag"] ?? "")) {
    evidence.push({ source: "http_header", indicator: "x-vercel-id + x-vercel-cache present without preview noindex header" });
    return { value: "production", confidence: "probable", evidence };
  }
  if (headers["strict-transport-security"] !== undefined && !/\.vercel\.app$|\.netlify\.app$|\.pages\.dev$/i.test(lowerHost)) {
    evidence.push({ source: "http_header", indicator: "HSTS enabled on custom domain" });
    return { value: "production", confidence: "probable", evidence };
  }
  if (envNames.has("VERCEL_ENV") || envNames.has("RAILWAY_ENVIRONMENT")) {
    evidence.push({ source: "env_var_name", indicator: "deployment environment variable name present (value not inspected)" });
  }
  return { value: "unknown", confidence: "unknown", evidence };
}

export function detectStackAndEnvironment(input: StackDetectionInput): StackDetectionReport {
  const originUrl = new URL(input.targetUrl);
  const host = originUrl.hostname.toLowerCase();
  const headers: Record<string, string> = {};
  for (const [k, v] of Object.entries(input.headers ?? {})) {
    headers[k.toLowerCase()] = v;
  }
  const html = input.html ?? "";
  const scriptUrls = input.scriptUrls ?? [];
  const inv = input.inventory;
  const externalHosts = (inv?.scripts.externalHosts ?? []).map((e) => e.host.toLowerCase());
  const routePaths = [
    ...(inv?.routes.pages ?? []).map((p) => p.path),
    ...(inv?.routes.apiPaths ?? []).map((p) => p.path),
  ];
  const deps = collectDependencyNames(input.packageJsons ?? [], input.lockfiles ?? []);
  const envNames = new Set<string>();
  for (const n of input.envVarNames ?? []) {
    const clean = sanitizeEnvName(n);
    if (clean) envNames.add(clean);
  }
  const configText = (input.configFiles ?? []).map((f) => f.content).join("\n");
  const sourceText = (input.sourceFiles ?? []).map((f) => f.content).join("\n");
  const combinedCode = `${html}\n${configText}\n${sourceText}`;
  const dnsTargets = (input.dnsSnapshot?.cnames ?? []).map((c) => c.target.toLowerCase());

  const c = new DetectionCollector();
  const checkDep = (pkgName: string, category: ProviderCategory, id: string, name: string, confidence: Exclude<DetectionConfidence, "unknown"> = "confirmed"): void => {
    const src = deps.get(pkgName.toLowerCase());
    if (src) c.add(category, id, name, confidence, { source: src, indicator: `dependency ${pkgName}` });
  };

  // --- Deployment Environment ---
  const deploymentEnvironment = detectDeploymentEnvironment(host, headers, html, envNames, configText);

  // --- Hosting Providers ---
  const server = (headers["server"] ?? "").toLowerCase();
  if (host.endsWith(".vercel.app")) c.add("hosting", "vercel", "Vercel", "confirmed", { source: "hostname", indicator: "hostname ends with .vercel.app" });
  if (headers["x-vercel-id"] !== undefined) c.add("hosting", "vercel", "Vercel", "confirmed", { source: "http_header", indicator: "header x-vercel-id" });
  if (server === "vercel") c.add("hosting", "vercel", "Vercel", "confirmed", { source: "http_header", indicator: "header server: Vercel" });
  if (dnsTargets.some((t) => t.includes("vercel-dns.com"))) c.add("hosting", "vercel", "Vercel", "confirmed", { source: "dns", indicator: "CNAME targets vercel-dns.com" });
  if (envNames.has("VERCEL") || envNames.has("VERCEL_URL")) c.add("hosting", "vercel", "Vercel", "confirmed", { source: "env_var_name", indicator: "VERCEL env var name" });

  if (host.endsWith(".netlify.app") || headers["x-nf-request-id"] !== undefined || server === "netlify" || dnsTargets.some((t) => t.includes("netlify.app"))) {
    c.add("hosting", "netlify", "Netlify", "confirmed", { source: headers["x-nf-request-id"] ? "http_header" : host.endsWith(".netlify.app") ? "hostname" : "dns", indicator: "Netlify deployment indicator" });
  }
  if (host.endsWith(".pages.dev") || host.endsWith(".workers.dev") || headers["cf-ray"] !== undefined || server === "cloudflare") {
    c.add("hosting", "cloudflare", "Cloudflare", headers["cf-ray"] !== undefined || host.endsWith(".pages.dev") ? "confirmed" : "probable", {
      source: host.endsWith(".pages.dev") || host.endsWith(".workers.dev") ? "hostname" : "http_header",
      indicator: headers["cf-ray"] ? "header cf-ray" : host.endsWith(".pages.dev") ? "hostname .pages.dev" : "server: cloudflare",
    });
  }
  if (headers["x-amz-cf-id"] !== undefined || headers["x-amz-request-id"] !== undefined || /cloudfront/i.test(headers["via"] ?? "") || dnsTargets.some((t) => t.includes("cloudfront.net") || t.includes("amazonaws.com"))) {
    c.add("hosting", "aws", "AWS", "confirmed", { source: headers["x-amz-cf-id"] ? "http_header" : "dns", indicator: "AWS CloudFront/ELB/S3 indicator" });
  }
  if (host.endsWith(".azurewebsites.net") || host.endsWith(".azurestaticapps.net") || headers["x-azure-ref"] !== undefined) {
    c.add("hosting", "azure", "Azure", "confirmed", { source: headers["x-azure-ref"] ? "http_header" : "hostname", indicator: "Azure hosting indicator" });
  }
  if (host.endsWith(".onrender.com") || headers["x-render-origin-server"] !== undefined) {
    c.add("hosting", "render", "Render", "confirmed", { source: headers["x-render-origin-server"] ? "http_header" : "hostname", indicator: "Render hosting indicator" });
  }
  if (host.endsWith(".up.railway.app") || host.endsWith(".railway.app") || envNames.has("RAILWAY_ENVIRONMENT")) {
    c.add("hosting", "railway", "Railway", "confirmed", { source: envNames.has("RAILWAY_ENVIRONMENT") ? "env_var_name" : "hostname", indicator: "Railway hosting indicator" });
  }
  if (host.endsWith(".fly.dev") || headers["fly-request-id"] !== undefined) {
    c.add("hosting", "fly", "Fly.io", "confirmed", { source: headers["fly-request-id"] ? "http_header" : "hostname", indicator: "Fly.io hosting indicator" });
  }
  if (host.endsWith(".github.io") || headers["x-github-request-id"] !== undefined) {
    c.add("hosting", "github_pages", "GitHub Pages", "confirmed", { source: headers["x-github-request-id"] ? "http_header" : "hostname", indicator: "GitHub Pages hosting indicator" });
  }
  if (host.endsWith(".web.app") || host.endsWith(".firebaseapp.com")) {
    c.add("hosting", "firebase_hosting", "Firebase Hosting", "confirmed", { source: "hostname", indicator: "Firebase Hosting domain" });
  }
  if (inv) {
    for (const d of inv.stack.filter((s) => s.category === "host")) {
      const id = canonicalProviderId(d.name);
      c.add("hosting", id, d.name, d.confidence === "high" ? "confirmed" : "probable", { source: "inventory", indicator: d.evidence[0] ?? d.name });
    }
    for (const d of inv.stack.filter((s) => s.category === "server" && !["vercel", "netlify", "cloudflare"].includes(s.name.toLowerCase()))) {
      if (["nginx", "apache", "caddy", "haproxy"].includes(d.name.toLowerCase())) {
        c.add("hosting", "self_hosted", `Self-hosted (${d.name})`, "probable", { source: "inventory", indicator: d.evidence[0] ?? d.name });
      }
    }
  }

  // --- Backend & Frontend Frameworks ---
  const poweredBy = headers["x-powered-by"] ?? "";
  if (/next\.js/i.test(poweredBy)) c.add("backend", "nextjs", "Next.js", "confirmed", { source: "http_header", indicator: "x-powered-by: Next.js" });
  if (Object.keys(headers).some((k) => k.startsWith("x-nextjs-"))) c.add("backend", "nextjs", "Next.js", "confirmed", { source: "http_header", indicator: "x-nextjs-* header" });
  if (scriptUrls.some((u) => u.includes("/_next/static/")) || html.includes("__NEXT_DATA__") || html.includes("self.__next_f")) {
    c.add("backend", "nextjs", "Next.js", "confirmed", { source: scriptUrls.some((u) => u.includes("/_next/static/")) ? "script_url" : "html", indicator: "Next.js runtime assets/hydration markers" });
  }
  checkDep("next", "backend", "nextjs", "Next.js");

  if (html.includes("__NUXT__") || scriptUrls.some((u) => u.includes("/_nuxt/"))) c.add("backend", "nuxt", "Nuxt", "confirmed", { source: "html", indicator: "Nuxt runtime marker" });
  checkDep("nuxt", "backend", "nuxt", "Nuxt");
  if (html.includes("__remixContext") || deps.has("@remix-run/node")) c.add("backend", "remix", "Remix", "confirmed", { source: html.includes("__remixContext") ? "html" : "package_json", indicator: "Remix marker" });
  if (html.includes("__sveltekit") || scriptUrls.some((u) => u.includes("/_app/immutable/"))) c.add("backend", "sveltekit", "SvelteKit", "confirmed", { source: "html", indicator: "SvelteKit marker" });
  checkDep("@sveltejs/kit", "backend", "sveltekit", "SvelteKit");
  if (html.includes("astro-island") || deps.has("astro")) c.add("backend", "astro", "Astro", "confirmed", { source: html.includes("astro-island") ? "html" : "package_json", indicator: "Astro marker" });
  if (/express/i.test(poweredBy)) c.add("backend", "express", "Express (Node.js)", "confirmed", { source: "http_header", indicator: "x-powered-by: Express" });
  checkDep("express", "backend", "express", "Express (Node.js)");
  checkDep("fastify", "backend", "fastify", "Fastify (Node.js)");
  checkDep("@nestjs/core", "backend", "nestjs", "NestJS (Node.js)");
  if (/django/i.test(server) || /csrftoken=/i.test(headers["set-cookie"] ?? "")) c.add("backend", "django", "Django (Python)", /django/i.test(server) ? "confirmed" : "probable", { source: "http_header", indicator: "Django csrftoken/server header" });
  if (/laravel_session=/i.test(headers["set-cookie"] ?? "") || /xsrf-token=/i.test(headers["set-cookie"] ?? "") && /php/i.test(poweredBy)) {
    c.add("backend", "laravel", "Laravel (PHP)", "confirmed", { source: "http_header", indicator: "laravel_session cookie" });
  }
  if (/php/i.test(poweredBy)) c.add("backend", "php", "PHP", "confirmed", { source: "http_header", indicator: "x-powered-by: PHP" });
  if (/uvicorn|gunicorn|werkzeug/i.test(server)) c.add("backend", "python", "Python", "confirmed", { source: "http_header", indicator: `server: ${server.slice(0, 30)}` });
  if (/phusion passenger|puma/i.test(server) || /_session_id=/i.test(headers["set-cookie"] ?? "") && /ruby/i.test(poweredBy)) {
    c.add("backend", "rails", "Ruby on Rails", "probable", { source: "http_header", indicator: "Rails server/cookie signature" });
  }
  if (deps.has("next") || deps.has("express") || deps.has("fastify") || deps.has("@nestjs/core")) {
    c.add("backend", "nodejs", "Node.js", "confirmed", { source: "package_json", indicator: "Node.js framework dependency" });
  }
  if (inv) {
    for (const d of inv.stack.filter((s) => s.category === "framework")) {
      const id = canonicalProviderId(d.name);
      c.add("backend", id, d.name, d.confidence === "high" ? "confirmed" : "probable", { source: "inventory", indicator: d.evidence[0] ?? d.name });
    }
  }

  // --- Database Providers (strictly evidence-based, never assumed) ---
  // Neon
  checkDep("@neondatabase/serverless", "database", "neon", "Neon (PostgreSQL)");
  if (/\b(?:ep-[a-z0-9-]+(?:-pooler)?\.[a-z0-9.-]*\.neon\.tech|neon\.tech)\b/i.test(combinedCode) || externalHosts.some((h) => h.endsWith(".neon.tech"))) {
    c.add("database", "neon", "Neon (PostgreSQL)", "confirmed", { source: externalHosts.some((h) => h.endsWith(".neon.tech")) ? "inventory" : "config", indicator: "neon.tech endpoint reference (value omitted)" });
  }
  if ([...envNames].some((e) => e.startsWith("NEON_"))) {
    c.add("database", "neon", "Neon (PostgreSQL)", "confirmed", { source: "env_var_name", indicator: "NEON_* env var name" });
  }

  // Supabase
  if ((inv?.backends.supabase.length ?? 0) > 0) {
    c.add("database", "supabase", "Supabase (PostgreSQL)", "confirmed", { source: "inventory", indicator: `${inv!.backends.supabase.length} Supabase project reference(s) detected` });
  }
  checkDep("@supabase/supabase-js", "database", "supabase", "Supabase (PostgreSQL)");
  checkDep("@supabase/ssr", "database", "supabase", "Supabase (PostgreSQL)");
  if (/[a-z]{20}\.supabase\.co/i.test(combinedCode) || externalHosts.some((h) => /^[a-z]{20}\.supabase\.co$/.test(h))) {
    c.add("database", "supabase", "Supabase (PostgreSQL)", "confirmed", { source: "config", indicator: "supabase.co project reference" });
  }
  if ([...envNames].some((e) => e === "NEXT_PUBLIC_SUPABASE_URL" || e === "SUPABASE_URL" || e === "SUPABASE_ANON_KEY" || e === "SUPABASE_SERVICE_ROLE_KEY")) {
    c.add("database", "supabase", "Supabase (PostgreSQL)", "confirmed", { source: "env_var_name", indicator: "SUPABASE_* env var name" });
  }

  // PostgreSQL (generic)
  checkDep("pg", "database", "postgresql", "PostgreSQL");
  checkDep("postgres", "database", "postgresql", "PostgreSQL");
  if (/\bpostgresql?:\/\//i.test(configText) || /\bprovider\s*=\s*["']postgresql["']/i.test(configText) || envNames.has("POSTGRES_URL") || envNames.has("PGHOST")) {
    c.add("database", "postgresql", "PostgreSQL", "confirmed", { source: envNames.has("POSTGRES_URL") ? "env_var_name" : "config", indicator: "PostgreSQL protocol/provider indicator (URL omitted)" });
  }
  if (c.has("neon") || c.has("supabase")) {
    c.add("database", "postgresql", "PostgreSQL", "confirmed", { source: "config", indicator: "managed PostgreSQL provider detected" });
  }

  // PlanetScale / MySQL
  checkDep("@planetscale/database", "database", "planetscale", "PlanetScale (MySQL)");
  if (/\bpscale|aws\.connect\.psdb\.cloud\b/i.test(combinedCode) || [...envNames].some((e) => e.startsWith("PLANETSCALE_"))) {
    c.add("database", "planetscale", "PlanetScale (MySQL)", "confirmed", { source: "config", indicator: "PlanetScale endpoint/env indicator" });
  }
  checkDep("mysql2", "database", "mysql", "MySQL");
  checkDep("mysql", "database", "mysql", "MySQL");
  if (/\bmysql:\/\//i.test(configText) || /\bprovider\s*=\s*["']mysql["']/i.test(configText) || c.has("planetscale")) {
    c.add("database", "mysql", "MySQL", "confirmed", { source: "config", indicator: "MySQL provider indicator" });
  }

  // MongoDB Atlas
  checkDep("mongodb", "database", "mongodb", "MongoDB");
  checkDep("mongoose", "database", "mongodb", "MongoDB");
  if (/\bmongodb\+srv:\/\//i.test(configText) || /\bcluster\d*\.[a-z0-9]+\.mongodb\.net\b/i.test(combinedCode) || envNames.has("MONGODB_URI")) {
    c.add("database", "mongodb_atlas", "MongoDB Atlas", "confirmed", { source: "config", indicator: "MongoDB Atlas SRV/env indicator (URI omitted)" });
  }

  // Turso / libSQL
  checkDep("@libsql/client", "database", "turso", "Turso (libSQL)");
  if (/\bturso\.io\b|\blibsql:\/\//i.test(combinedCode) || envNames.has("TURSO_DATABASE_URL") || envNames.has("TURSO_AUTH_TOKEN")) {
    c.add("database", "turso", "Turso (libSQL)", "confirmed", { source: "config", indicator: "Turso/libSQL indicator (token omitted)" });
  }

  // Firebase Firestore
  if ((inv?.backends.firebase.length ?? 0) > 0) {
    c.add("database", "firebase_firestore", "Firebase Firestore", "confirmed", { source: "inventory", indicator: "Firebase config detected in public inventory" });
  }
  checkDep("firebase", "database", "firebase_firestore", "Firebase Firestore", "probable");
  checkDep("firebase-admin", "database", "firebase_firestore", "Firebase Firestore", "probable");

  // Upstash Redis
  checkDep("@upstash/redis", "database", "upstash_redis", "Upstash Redis");
  if (envNames.has("UPSTASH_REDIS_REST_URL") || /\.upstash\.io\b/i.test(combinedCode)) {
    c.add("database", "upstash_redis", "Upstash Redis", "confirmed", { source: "config", indicator: "Upstash Redis indicator" });
  }

  // Convex
  checkDep("convex", "database", "convex", "Convex");
  if (externalHosts.some((h) => h.endsWith(".convex.cloud") || h.endsWith(".convex.site")) || envNames.has("CONVEX_DEPLOYMENT")) {
    c.add("database", "convex", "Convex", "confirmed", { source: "inventory", indicator: "Convex deployment indicator" });
  }

  // ORMs (probable clue, never claims a specific host!)
  checkDep("prisma", "database", "prisma_orm", "Prisma ORM", "probable");
  checkDep("@prisma/client", "database", "prisma_orm", "Prisma ORM", "probable");
  checkDep("drizzle-orm", "database", "drizzle_orm", "Drizzle ORM", "probable");

  // --- Authentication Providers ---
  if (c.has("supabase") && (/\bsupabase\.auth\b|@supabase\/ssr|auth\/v1/i.test(combinedCode) || routePaths.some((p) => p.includes("/auth/callback")))) {
    c.add("auth", "supabase_auth", "Supabase Auth", "confirmed", { source: "source", indicator: "Supabase Auth usage/callback marker" });
  }
  checkDep("@clerk/nextjs", "auth", "clerk", "Clerk");
  checkDep("@clerk/clerk-react", "auth", "clerk", "Clerk");
  if (externalHosts.some((h) => h.endsWith(".clerk.accounts.dev") || h === "clerk.com") || /\b__clerk\b|clerk\.accounts\.dev/i.test(combinedCode) || envNames.has("CLERK_SECRET_KEY") || envNames.has("NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY")) {
    c.add("auth", "clerk", "Clerk", "confirmed", { source: "html", indicator: "Clerk client/domain/env indicator" });
  }
  checkDep("@auth0/nextjs-auth0", "auth", "auth0", "Auth0");
  checkDep("@auth0/auth0-react", "auth", "auth0", "Auth0");
  if (externalHosts.some((h) => h.endsWith(".auth0.com")) || envNames.has("AUTH0_DOMAIN") || envNames.has("AUTH0_SECRET")) {
    c.add("auth", "auth0", "Auth0", "confirmed", { source: "inventory", indicator: "Auth0 domain/env indicator" });
  }
  checkDep("next-auth", "auth", "nextauth", "NextAuth / Auth.js");
  checkDep("@auth/core", "auth", "nextauth", "NextAuth / Auth.js");
  if (/next-auth\.session-token|__Secure-next-auth|authjs\.session-token/i.test(headers["set-cookie"] ?? "") || routePaths.some((p) => p.includes("/api/auth/session") || p.includes("/api/auth/providers")) || envNames.has("NEXTAUTH_SECRET") || envNames.has("AUTH_SECRET")) {
    c.add("auth", "nextauth", "NextAuth / Auth.js", "confirmed", { source: "http_header", indicator: "NextAuth/Auth.js cookie, route, or env name" });
  }
  if (externalHosts.some((h) => h === "identitytoolkit.googleapis.com" || h === "securetoken.googleapis.com")) {
    c.add("auth", "firebase_auth", "Firebase Auth", "confirmed", { source: "inventory", indicator: "Firebase Auth endpoint reference" });
  }
  checkDep("better-auth", "auth", "better_auth", "Better Auth");
  checkDep("lucia", "auth", "lucia", "Lucia Auth");
  checkDep("@kinde-oss/kinde-auth-nextjs", "auth", "kinde", "Kinde");
  checkDep("@workos-inc/authkit-nextjs", "auth", "workos", "WorkOS AuthKit");
  if (c.byCategory("auth").length === 0 && (routePaths.some((p) => /\/(?:login|signin|signup|register)\b/i.test(p)) || /(?:session|sid|auth_token|jwt)=/i.test(headers["set-cookie"] ?? ""))) {
    c.add("auth", "custom_auth", "Custom Authentication", "probable", { source: "inventory", indicator: "login/signup routes or session cookie present without known managed auth provider" });
  }

  // --- Storage Providers ---
  if (c.has("supabase") && (/storage\/v1|supabase\.storage/i.test(combinedCode) || (inv?.resources.some((r) => r.kind === "bucket") ?? false))) {
    c.add("storage", "supabase_storage", "Supabase Storage", "confirmed", { source: "inventory", indicator: "Supabase Storage bucket/API reference" });
  }
  checkDep("@aws-sdk/client-s3", "storage", "aws_s3", "AWS S3");
  if (externalHosts.some((h) => h.endsWith(".s3.amazonaws.com") || h.includes(".s3.")) || /\b\.s3[.-][a-z0-9-]+\.amazonaws\.com\b/i.test(combinedCode)) {
    c.add("storage", "aws_s3", "AWS S3", "confirmed", { source: "inventory", indicator: "S3 bucket hostname reference" });
  }
  if (externalHosts.some((h) => h.endsWith(".r2.cloudflarestorage.com") || h.endsWith(".r2.dev")) || envNames.has("R2_BUCKET_NAME") || envNames.has("CLOUDFLARE_R2_BUCKET")) {
    c.add("storage", "cloudflare_r2", "Cloudflare R2", "confirmed", { source: "inventory", indicator: "Cloudflare R2 endpoint/env indicator" });
  }
  if ((inv?.backends.firebase.some((f) => Boolean(f.storageBucket)) ?? false) || externalHosts.some((h) => h.endsWith(".firebasestorage.app") || h.endsWith(".appspot.com"))) {
    c.add("storage", "firebase_storage", "Firebase Storage", "confirmed", { source: "inventory", indicator: "Firebase Storage bucket reference" });
  }
  checkDep("@vercel/blob", "storage", "vercel_blob", "Vercel Blob");
  if (externalHosts.some((h) => h.endsWith(".public.blob.vercel-storage.com")) || envNames.has("BLOB_READ_WRITE_TOKEN")) {
    c.add("storage", "vercel_blob", "Vercel Blob", "confirmed", { source: "inventory", indicator: "Vercel Blob hostname/env indicator" });
  }
  checkDep("uploadthing", "storage", "uploadthing", "UploadThing");
  checkDep("cloudinary", "storage", "cloudinary", "Cloudinary");

  // --- External Services (Payments, AI, Analytics, Email, Queues) ---
  const serviceChecks: Array<[string, string, string, string[], RegExp?]> = [
    ["stripe", "Stripe", "stripe", ["STRIPE_SECRET_KEY", "NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY"], /js\.stripe\.com|api\.stripe\.com/i],
    ["paddle", "Paddle", "paddle", ["PADDLE_API_KEY"], /cdn\.paddle\.com/i],
    ["openai", "OpenAI", "openai", ["OPENAI_API_KEY"], /api\.openai\.com/i],
    ["anthropic", "Anthropic", "@anthropic-ai/sdk", ["ANTHROPIC_API_KEY"], /api\.anthropic\.com/i],
    ["gemini", "Google Gemini", "@google/generative-ai", ["GEMINI_API_KEY", "GOOGLE_API_KEY"], /generativelanguage\.googleapis\.com/i],
    ["groq", "Groq", "groq-sdk", ["GROQ_API_KEY"], /api\.groq\.com/i],
    ["openrouter", "OpenRouter", "openrouter", ["OPENROUTER_API_KEY"], /openrouter\.ai/i],
    ["resend", "Resend", "resend", ["RESEND_API_KEY"], /api\.resend\.com/i],
    ["sentry", "Sentry", "@sentry/nextjs", ["SENTRY_DSN", "NEXT_PUBLIC_SENTRY_DSN"], /sentry\.io|ingest\.sentry\.io/i],
    ["posthog", "PostHog", "posthog-js", ["NEXT_PUBLIC_POSTHOG_KEY"], /posthog\.com/i],
    ["mixpanel", "Mixpanel", "mixpanel-browser", ["MIXPANEL_TOKEN"], /mixpanel\.com/i],
    ["intercom", "Intercom", "intercom", ["INTERCOM_APP_ID"], /intercom\.io|intercomcdn\.com/i],
    ["inngest", "Inngest", "inngest", ["INNGEST_EVENT_KEY"], /inngest\.com/i],
    ["qstash", "Upstash QStash", "@upstash/qstash", ["QSTASH_TOKEN"], /qstash\.upstash\.io/i],
    ["trigger_dev", "Trigger.dev", "@trigger.dev/sdk", ["TRIGGER_SECRET_KEY"], /trigger\.dev/i],
    ["pusher", "Pusher", "pusher", ["PUSHER_APP_ID"], /pusher\.com/i],
  ];

  for (const [id, name, depName, vars, re] of serviceChecks) {
    checkDep(depName, "external_service", id, name);
    for (const v of vars) {
      if (envNames.has(v)) c.add("external_service", id, name, "confirmed", { source: "env_var_name", indicator: `env var name ${v}` });
    }
    if (re && (re.test(combinedCode) || externalHosts.some((h) => re.test(h)))) {
      c.add("external_service", id, name, "confirmed", { source: "inventory", indicator: `${name} host/endpoint reference` });
    }
  }
  if (inv) {
    for (const k of inv.thirdPartyKeys) {
      const id = k.provider.toLowerCase().replace(/[^a-z0-9]+/g, "_");
      c.add("external_service", id, k.provider, "confirmed", { source: "inventory", indicator: `public identifier/key metadata (${k.kind})` });
    }
  }

  const hosting = c.byCategory("hosting");
  const backend = c.byCategory("backend");
  const database = c.byCategory("database");
  const auth = c.byCategory("auth");
  const storage = c.byCategory("storage");
  const externalServices = c.byCategory("external_service");

  const unknownCategories: ProviderCategory[] = [];
  if (hosting.length === 0) unknownCategories.push("hosting");
  if (backend.length === 0) unknownCategories.push("backend");
  if (database.length === 0) unknownCategories.push("database");
  if (auth.length === 0) unknownCategories.push("auth");
  if (storage.length === 0) unknownCategories.push("storage");

  // --- Adaptive Audit Plan based strictly on detected providers ---
  const recommendedChecks: RecommendedCheck[] = [
    { id: "web_posture", category: "general", provider: "HTTP", tool: "web_posture", reason: "Check security headers, CORS, and cookie flags on every target." },
    { id: "recon_scan", category: "general", provider: "Web", tool: "recon_scan", reason: "Enumerate public routes, bundles, source maps, and exposed files." },
    { id: "dns_tls_audit", category: "general", provider: "DNS/TLS", tool: "dns_tls_audit", reason: "Verify SPF, DMARC, CAA, dangling CNAMEs, and TLS posture." },
  ];
  const skippedProviderChecks: SkippedProviderCheck[] = [];

  if (c.has("nextjs")) {
    recommendedChecks.push({ id: "nextjs_middleware_check", category: "backend", provider: "Next.js", tool: "deps_supply_chain", reason: "Next.js detected: check middleware-only auth bypass and known framework CVEs when source/lockfile is available." });
  }
  if (c.has("neon")) {
    recommendedChecks.push({ id: "neon_postgres_checks", category: "database", provider: "Neon (PostgreSQL)", tool: "internals_audit", reason: "Neon detected: verify SSL mode, least-privilege PostgreSQL grants, RLS policies, and branch/connection pooling exposure via SQL/catalog snapshot." });
  }
  if (c.has("supabase")) {
    recommendedChecks.push({ id: "supabase_anon_checks", category: "database", provider: "Supabase", tool: "anon_access_check", reason: "Supabase detected: run bounded limit=1 anonymous Data API/RPC checks." });
    recommendedChecks.push({ id: "supabase_internals_checks", category: "database", provider: "Supabase", tool: "internals_audit", reason: "Supabase detected: review RLS policies, grants, views, and security definer functions when SQL/catalog is supplied." });
  } else {
    skippedProviderChecks.push({ provider: "Supabase Data API / RLS", category: "database", reason: "Supabase was not reliably detected on this target." });
  }
  if (!c.has("neon")) {
    skippedProviderChecks.push({ provider: "Neon PostgreSQL checks", category: "database", reason: "Neon was not reliably detected on this target." });
  }
  if (c.has("planetscale") || c.has("mysql")) {
    recommendedChecks.push({ id: "mysql_checks", category: "database", provider: "MySQL / PlanetScale", tool: "secrets_scan", reason: "MySQL/PlanetScale detected: check for exposed DB connection strings and review parameterized query usage in source." });
  }
  if (c.has("mongodb_atlas") || c.has("mongodb")) {
    recommendedChecks.push({ id: "mongodb_checks", category: "database", provider: "MongoDB", tool: "secrets_scan", reason: "MongoDB detected: check for exposed SRV URIs and NoSQL operator injection patterns when source is available." });
  }
  if (c.has("turso")) {
    recommendedChecks.push({ id: "turso_checks", category: "database", provider: "Turso (libSQL)", tool: "secrets_scan", reason: "Turso detected: ensure TURSO_AUTH_TOKEN is never bundled client-side and verify read/write token scoping." });
  }
  if (c.has("firebase_firestore")) {
    recommendedChecks.push({ id: "firebase_checks", category: "database", provider: "Firebase", tool: "attack_plan_build", reason: "Firebase detected: verify Firestore/Storage security rules and public read boundaries." });
  }
  if (c.has("supabase_storage") || c.has("aws_s3") || c.has("cloudflare_r2") || c.has("firebase_storage") || c.has("vercel_blob")) {
    recommendedChecks.push({ id: "storage_exposure", category: "storage", provider: storage.map((s) => s.name).join(", "), tool: "storage_audit", reason: "Cloud storage provider detected: check bucket listing/ACL policies and signed-URL lifetimes." });
  } else {
    skippedProviderChecks.push({ provider: "Object storage policy probes", category: "storage", reason: "No object storage provider was reliably detected from public evidence." });
  }
  if (auth.length > 0) {
    recommendedChecks.push({ id: "auth_session_checks", category: "auth", provider: auth.map((a) => a.name).join(", "), tool: "auth_audit", reason: "Authentication provider detected: check cookie flags, JWT handling, redirect rules, and token storage." });
  }
  if (c.has("openai") || c.has("anthropic") || c.has("gemini") || c.has("groq") || c.has("openrouter")) {
    recommendedChecks.push({ id: "ai_endpoint_checks", category: "external_service", provider: "AI provider", tool: "ai_mcp_audit", reason: "AI service integration detected: verify auth, per-user rate/spend quotas, and client-side key exposure." });
  }
  if (externalServices.some((s) => ["posthog", "mixpanel", "sentry", "intercom"].includes(s.id))) {
    recommendedChecks.push({ id: "egress_checks", category: "external_service", provider: "Analytics/Support vendor", tool: "egress_audit", reason: "Third-party telemetry/support vendor detected: check outbound payload metadata for PII/token leakage." });
  }

  const limitations: string[] = [];
  if (database.length === 0) {
    limitations.push("Database provider could not be reliably identified from public evidence alone; database-specific checks were skipped rather than guessed.");
  }
  if (auth.length === 0) {
    limitations.push("Authentication provider could not be reliably identified from public evidence alone.");
  }
  if (storage.length === 0) {
    limitations.push("Object storage provider could not be reliably identified from public evidence alone.");
  }
  if (!input.packageJsons?.length && !input.sourceFiles?.length && !input.configFiles?.length && !input.envVarNames?.length) {
    limitations.push("Server-side database/backend providers (e.g. Neon, PostgreSQL, MySQL, MongoDB, Turso) often do not expose public browser signals without source/config/env-name access.");
  }

  return {
    schema: 1,
    targetOrigin: originUrl.origin,
    deploymentEnvironment,
    hosting,
    backend,
    database,
    auth,
    storage,
    externalServices,
    unknownCategories,
    recommendedChecks,
    skippedProviderChecks,
    limitations,
  };
}

export function summarizeStackDetection(report: StackDetectionReport): string {
  const fmt = (items: readonly ProviderDetection[]): string =>
    items.length === 0 ? "unknown" : items.map((i) => `${i.name} (${i.confidence})`).join(", ");
  return [
    `environment ${report.deploymentEnvironment.value} (${report.deploymentEnvironment.confidence})`,
    `hosting     ${fmt(report.hosting)}`,
    `backend     ${fmt(report.backend)}`,
    `database    ${fmt(report.database)}`,
    `auth        ${fmt(report.auth)}`,
    `storage     ${fmt(report.storage)}`,
    `services    ${fmt(report.externalServices)}`,
    `checks      ${report.recommendedChecks.length} recommended, ${report.skippedProviderChecks.length} skipped`,
  ].join("\n");
}
