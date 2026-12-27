import type { CapturedBrowserRequest } from "../browser/crawler.js";
import type { OutboundVendorEvent } from "./types.js";

// Converts live browser request captures (URLs + query/body field names ONLY, never values)
// into OutboundVendorEvent[] for runEgressAudit.

interface VendorMatcher {
  vendor: string;
  category: NonNullable<OutboundVendorEvent["category"]>;
  hostRe: RegExp;
}

const VENDORS: readonly VendorMatcher[] = [
  { vendor: "posthog", category: "analytics", hostRe: /(?:^|\.)(?:posthog\.com|i\.posthog\.com)$/i },
  { vendor: "mixpanel", category: "analytics", hostRe: /(?:^|\.)mixpanel\.com$/i },
  { vendor: "segment", category: "analytics", hostRe: /(?:^|\.)segment\.(?:io|com)$/i },
  { vendor: "google_analytics", category: "analytics", hostRe: /(?:^|\.)(?:google-analytics\.com|analytics\.google\.com)$/i },
  { vendor: "sentry", category: "error_tracking", hostRe: /(?:^|\.)sentry\.io$/i },
  { vendor: "fullstory", category: "session_replay", hostRe: /(?:^|\.)fullstory\.com$/i },
  { vendor: "hotjar", category: "session_replay", hostRe: /(?:^|\.)hotjar\.(?:com|io)$/i },
  { vendor: "intercom", category: "support", hostRe: /(?:^|\.)intercom\.(?:io|com)$/i },
  { vendor: "zendesk", category: "support", hostRe: /(?:^|\.)zendesk\.com$/i },
  { vendor: "crisp", category: "chat", hostRe: /(?:^|\.)crisp\.chat$/i },
];

export function extractVendorEventsFromRequests(
  appOrigin: string,
  requests: readonly CapturedBrowserRequest[],
): OutboundVendorEvent[] {
  let appHost = "";
  try {
    appHost = new URL(appOrigin).hostname.toLowerCase();
  } catch {
    // leave empty
  }

  const events: OutboundVendorEvent[] = [];
  for (const req of requests) {
    let u: URL;
    try {
      u = new URL(req.url);
    } catch {
      continue;
    }
    const host = u.hostname.toLowerCase();
    if (host === appHost || (u.protocol !== "https:" && u.protocol !== "http:")) continue;
    const fields = [...new Set([...req.queryKeys, ...req.bodyKeys])];
    if (fields.length === 0) continue;

    const matched = VENDORS.find((v) => v.hostRe.test(host));
    events.push({
      vendor: matched?.vendor ?? host,
      destination: `${u.origin}${u.pathname}`,
      category: matched?.category ?? "other",
      fields,
    });
  }
  return events;
}
