export interface WafDetection {
  detected: boolean;
  provider?: "vercel" | "cloudflare" | "aws_waf" | "datadome" | "imperva" | "perimeterx" | "sucuri" | "generic";
  matchedHeader?: string;
}

const WAF_HEADER_PROVIDERS: ReadonlyArray<[string, NonNullable<WafDetection["provider"]>]> = [
  ["x-vercel-challenge-token", "vercel"],
  ["x-vercel-mitigated", "vercel"],
  ["cf-mitigated", "cloudflare"],
  ["cf-chl-bypass", "cloudflare"],
  ["x-amzn-waf-action", "aws_waf"],
  ["x-datadome", "datadome"],
  ["x-dd-b", "datadome"],
  ["x-iinfo", "imperva"],
  ["x-px-authorization", "perimeterx"],
  ["x-sucuri-id", "sucuri"],
];

/**
 * Single source of truth for detecting WAF / anti-bot challenge headers across
 * recon, web posture, conditional auth, and Big Mode orchestration.
 * Never attempts to bypass protections.
 */
export function detectWafChallenge(
  headersOrNames: Readonly<Record<string, string>> | readonly string[],
  status?: number | null,
): WafDetection {
  const names = Array.isArray(headersOrNames)
    ? headersOrNames.map((n) => n.toLowerCase())
    : Object.keys(headersOrNames).map((n) => n.toLowerCase());
  const headerSet = new Set(names);

  for (const [header, provider] of WAF_HEADER_PROVIDERS) {
    if (!headerSet.has(header)) continue;
    // x-sucuri-id and x-iinfo can appear on normal 200 responses; require a challenge/block status for those.
    if ((provider === "sucuri" || provider === "imperva") && status !== undefined && status !== null && status !== 403 && status !== 429 && status !== 503) {
      continue;
    }
    return { detected: true, provider, matchedHeader: header };
  }
  return { detected: false };
}

export function hasWafChallengeHeaders(
  headersOrNames: Readonly<Record<string, string>> | readonly string[],
  status?: number | null,
): boolean {
  return detectWafChallenge(headersOrNames, status).detected;
}
