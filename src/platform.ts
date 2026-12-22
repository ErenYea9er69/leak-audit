// Hosts and paths that are never a target, whatever the scope file says.
// Matching is on the WHATWG-normalised hostname, so case, IDN and dot-segment tricks are already resolved.

const LABEL = "[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?";
const TLD = "(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})";

/** A plain DNS name with at least one dot. Rejects IPs, localhost, uppercase. */
export const HOSTNAME_RE = new RegExp(`^(?:${LABEL}\\.)+${TLD}$`);
/** Same, with an optional leading `*.` that matches subdomains only. */
export const HOST_PATTERN_RE = new RegExp(`^(?:\\*\\.)?(?:${LABEL}\\.)+${TLD}$`);

export function hostMatches(host: string, pattern: string): boolean {
  if (pattern.startsWith("*.")) {
    const base = pattern.slice(2);
    return host.length > base.length + 1 && host.endsWith(`.${base}`);
  }
  return host === pattern;
}

// Platform infrastructure: management APIs, dashboards, payment processors, builder platforms, code hosts,
// AI providers and third-party identity endpoints. A stranger test never needs to touch any of them, and a
// scope file that lists one is a mistake or an attempt to point the tool at someone else.
// Client apps hosted on lovable.app / vercel.app etc. are NOT listed here; they are the targets.
// Firestore and Realtime Database hosts are not listed: they can be a client's data backend and a target later.
const BLOCKED_HOSTS = [
  "supabase.com", "*.supabase.com",
  "stripe.com", "*.stripe.com",
  "paypal.com", "*.paypal.com",
  "lovable.dev", "*.lovable.dev",
  "bolt.new", "*.bolt.new",
  "stackblitz.com", "*.stackblitz.com",
  "vercel.com", "*.vercel.com",
  "netlify.com", "*.netlify.com",
  "github.com", "*.github.com",
  "api.openai.com", "api.anthropic.com",
  "auth0.com", "*.auth0.com",
  "okta.com", "*.okta.com", "oktapreview.com", "*.oktapreview.com",
  "clerk.com", "*.clerk.com", "clerk.accounts.dev", "*.clerk.accounts.dev",
  "accounts.google.com", "oauth2.googleapis.com",
  "identitytoolkit.googleapis.com", "securetoken.googleapis.com",
  // Other Supabase-owned domains (older and internal names). Project hosts are <ref>.supabase.co only.
  "supabase.io", "*.supabase.io", "supabase.net", "*.supabase.net", "supabase.green", "*.supabase.green", "supabase.red", "*.supabase.red",
  // Payment processors, like Stripe and PayPal above.
  "paddle.com", "*.paddle.com", "lemonsqueezy.com", "*.lemonsqueezy.com", "braintreegateway.com", "*.braintreegateway.com",
  "adyen.com", "*.adyen.com", "squareup.com", "*.squareup.com", "razorpay.com", "*.razorpay.com",
];

export function isBlockedHost(host: string): boolean {
  // "supabase.com." with a trailing dot is the same host in DNS; the URL parser keeps the dot, so it is removed here.
  const h = host.endsWith(".") ? host.slice(0, -1) : host;
  return BLOCKED_HOSTS.some((p) => hostMatches(h, p));
}

export function normalizePath(path: string): string {
  let s = path;
  for (let i = 0; i < 2; i++) {
    try {
      const decoded = decodeURIComponent(s);
      if (decoded === s) break;
      s = decoded;
    } catch {
      break;
    }
  }
  return s.toLowerCase().replace(/\/{2,}/g, "/");
}

/**
 * Supabase auth (GoTrue) lives under /auth/v1 on project hosts and on custom domains.
 * Matched anywhere in the path, so a reverse-proxy prefix such as /supabase/auth/v1 does not hide it.
 */
export function isBlockedPath(path: string): boolean {
  return /(?:^|\/)auth\/v\d+(?:\/|$)/.test(normalizePath(path));
}

/**
 * The PostgREST table path (`/rest/v1/<name>...`) after decoding and case folding, or null if this is not one.
 * Matched anywhere in the path, like the auth block above: behind a reverse proxy the same table read can arrive as
 * `/supabase/rest/v1/users` or `/v1/rest/v1/users`, and the `limit` rule must not depend on where the prefix sits.
 */
export function restPath(pathname: string): string | null {
  const n = normalizePath(pathname);
  return /(?:^|\/)rest\/v1\/[^/]+/.test(n) ? n : null;
}

// A wildcard over one of these would authorise strangers' apps. Short offline list, not the full Public Suffix List.
// The pattern below it catches the ccTLD second-level suffixes (co.za, org.uk, com.tn, ...) that the list does not name.
const MULTI_TENANT_BASES = new Set([
  "lovable.app", "lovableproject.com", "vercel.app", "netlify.app", "pages.dev", "workers.dev",
  "github.io", "gitlab.io", "web.app", "firebaseapp.com", "herokuapp.com", "onrender.com",
  "fly.dev", "railway.app", "bolt.host", "stackblitz.io", "webcontainer.io", "supabase.co",
  "azurewebsites.net", "amazonaws.com", "cloudfront.net",
  "appspot.com", "cloudfunctions.net", "run.app", "azurestaticapps.net", "convex.cloud", "convex.site",
  "up.railway.app", "koyeb.app", "hf.space", "replit.dev", "azurecontainerapps.io", "s3.amazonaws.com",
  "firebasestorage.app", "supabase.in", "deno.site",
  "replit.app", "repl.co", "glitch.me", "surge.sh", "ngrok.io", "ngrok-free.app", "trycloudflare.com",
  "deno.dev", "val.run", "framer.app", "framer.website", "webflow.io", "wixsite.com", "bubbleapps.io",
  "blogspot.com", "wordpress.com", "carrd.co",
]);
const CC_SECOND_LEVEL = /^(?:ac|co|com|edu|go|gob|gov|gv|ltd|mil|ne|net|nom|or|org|plc|sch)\.[a-z]{2}$/;

export function isMultiTenantBase(base: string): boolean {
  return MULTI_TENANT_BASES.has(base) || CC_SECOND_LEVEL.test(base);
}

/** A shared hosting domain itself (`vercel.app`), as opposed to one app on it (`my-app.vercel.app`). */
export function isSharedHostingApex(host: string): boolean {
  return MULTI_TENANT_BASES.has(host);
}

const SUPABASE_PROJECT_HOST = /^[a-z]{20}\.supabase\.co$/;

/**
 * A host under supabase.co that is not a project host. Project hosts are `<20 letters>.supabase.co`; anything else under
 * that domain (status, realtime, the platform's own services) belongs to Supabase, not to the owner who signed the scope.
 * The bare apex `supabase.co` is handled by the shared-hosting rules, so it is not reported here.
 */
export function isPlatformSupabaseHost(host: string): boolean {
  const h = host.endsWith(".") ? host.slice(0, -1) : host;
  return h.endsWith(".supabase.co") && !SUPABASE_PROJECT_HOST.test(h);
}
