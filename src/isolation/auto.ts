import type { CapturedBrowserRequest } from "../browser/crawler.js";
import type { BypassTarget, HorizontalTarget, IsolationConfig, VerticalTarget } from "./types.js";

// Automatic A/B isolation plan builder.
// Converts captured Account A browser/HAR requests into a ready-to-run IsolationConfig
// so operators do not have to hand-write isolation.json for every route.

const ADMIN_ROUTE_RE = /\/(?:admin|internal|staff|superuser|ops|audit|billing\/all|users\/all|export)/i;
const ID_SEGMENT_RE = /(?:^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$|^\d{2,}$)/i;
const API_PREFIX_RE = /\/(?:api|rest\/v1|v\d+)\//i;

function safeSlug(url: string): string {
  try {
    const u = new URL(url);
    return u.pathname.replace(/[^a-zA-Z0-9]+/g, "_").replace(/^_|_$/g, "").slice(0, 40) || "root";
  } catch {
    return "route";
  }
}

export interface AutoIsolationOptions {
  appOrigin: string;
  accountARequests: readonly CapturedBrowserRequest[];
  accountBIds?: readonly string[];
}

export interface AutoIsolationSummary {
  config: IsolationConfig;
  horizontalCount: number;
  verticalCount: number;
  bypassCount: number;
  skippedNonGet: number;
}

export function buildAutoIsolationConfig(opts: AutoIsolationOptions): AutoIsolationSummary {
  const origin = new URL(opts.appOrigin).origin;
  const horizontal: HorizontalTarget[] = [];
  const vertical: VerticalTarget[] = [];
  const bypass: BypassTarget[] = [];
  const seen = new Set<string>();
  let skippedNonGet = 0;

  for (const req of opts.accountARequests) {
    if (req.method.toUpperCase() !== "GET") {
      skippedNonGet++;
      continue;
    }
    let u: URL;
    try {
      u = new URL(req.url);
    } catch {
      continue;
    }
    if (u.protocol !== "https:") continue;
    const cleanUrl = `${u.origin}${u.pathname}${u.search}`;
    if (seen.has(cleanUrl)) continue;
    seen.add(cleanUrl);

    const slug = safeSlug(cleanUrl);
    const segments = u.pathname.split("/").filter(Boolean);
    const hasIdSegment = segments.some((s) => ID_SEGMENT_RE.test(s));
    const hasIdQuery = ["id", "user_id", "owner_id", "account_id", "org_id", "tenant_id", "order_id"].some((k) =>
      u.searchParams.has(k),
    );

    if (ADMIN_ROUTE_RE.test(u.pathname)) {
      vertical.push({
        name: `auto_admin_${slug}`,
        url: cleanUrl,
        adminRole: "admin_test_org",
        attackerRoles: ["anon", "user_a", "user_b"],
      });
    } else if (hasIdSegment || hasIdQuery) {
      const ownerId =
        segments.find((s) => ID_SEGMENT_RE.test(s)) ??
        u.searchParams.get("id") ??
        u.searchParams.get("order_id") ??
        undefined;
      horizontal.push({
        name: `auto_idor_${slug}`,
        ownerRole: "user_a",
        attackerRole: "user_b",
        url: cleanUrl,
        ...(ownerId !== undefined ? { ownerId } : {}),
      });
    } else if (u.origin !== origin || API_PREFIX_RE.test(u.pathname)) {
      bypass.push({
        name: `auto_api_${slug}`,
        url: cleanUrl,
        attackerRoles: ["anon"],
        baselineRole: "user_a",
      });
    }
  }

  return {
    config: {
      anonKeyEnv: "ANON_KEY",
      roles: {},
      horizontal: horizontal.slice(0, 40),
      vertical: vertical.slice(0, 40),
      tenant: [],
      bypass: bypass.slice(0, 40),
      massAssignment: [],
    },
    horizontalCount: Math.min(horizontal.length, 40),
    verticalCount: Math.min(vertical.length, 40),
    bypassCount: Math.min(bypass.length, 40),
    skippedNonGet,
  };
}
