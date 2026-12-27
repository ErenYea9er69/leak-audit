import { classifyKey, fingerprint12 } from "../recon/keys.js";
import type { SecretClassification, SecretPatternHit, SecretSeverity } from "./types.js";

// Secret scanner & key classifier (B/R).
// Separates expected public/publishable keys (anon JWT, sb_publishable_, pk_live_, phc_, GA4, GTM)
// from real secret-class credentials so reports stay free of false positives.
// Raw matched values are fingerprinted in memory and immediately discarded.

interface PatternRule {
  provider: string;
  kind: string;
  classification: SecretClassification;
  severity: SecretSeverity;
  re: RegExp;
}

const RULES: readonly PatternRule[] = [
    // Critical secrets
    { provider: "supabase", kind: "supabase_secret_key", classification: "secret", severity: "critical", re: /(?<![A-Za-z0-9_-])sb_secret_[A-Za-z0-9_-]{12,}/g },
    { provider: "supabase", kind: "supabase_access_token", classification: "secret", severity: "critical", re: /(?<![A-Za-z0-9_-])sbp_[a-f0-9]{20,}/gi },
    { provider: "stripe", kind: "stripe_secret_key_live", classification: "secret", severity: "critical", re: /(?<![A-Za-z0-9_])(?:sk_live_|rk_live_)[A-Za-z0-9]{16,}/g },
    { provider: "stripe", kind: "stripe_secret_key_test", classification: "secret", severity: "medium", re: /(?<![A-Za-z0-9_])(?:sk_test_|rk_test_)[A-Za-z0-9]{16,}/g },
    { provider: "openai", kind: "openai_api_key", classification: "secret", severity: "critical", re: /(?<![A-Za-z0-9_-])sk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{24,}/g },
    { provider: "anthropic", kind: "anthropic_api_key", classification: "secret", severity: "critical", re: /(?<![A-Za-z0-9_-])sk-ant-[A-Za-z0-9_-]{20,}/g },
    { provider: "openrouter", kind: "openrouter_api_key", classification: "secret", severity: "critical", re: /(?<![A-Za-z0-9_-])sk-or-v1-[A-Za-z0-9]{32,}/g },
    { provider: "groq", kind: "groq_api_key", classification: "secret", severity: "critical", re: /(?<![A-Za-z0-9_-])gsk_[A-Za-z0-9]{24,}/g },
    { provider: "huggingface", kind: "huggingface_token", classification: "secret", severity: "high", re: /(?<![A-Za-z0-9_-])hf_[A-Za-z0-9]{24,}/g },
    { provider: "pinecone", kind: "pinecone_api_key", classification: "secret", severity: "high", re: /(?<![A-Za-z0-9_-])pcsk_[A-Za-z0-9_-]{24,}/g },
    // Google API keys can be spendable if Gemini/Generative Language API is enabled on the project (judge by capability, not prefix).
    { provider: "google", kind: "google_api_key_check_gemini_capability", classification: "secret", severity: "medium", re: /(?<![A-Za-z0-9_-])AIza[0-9A-Za-z_-]{35}(?![A-Za-z0-9_-])/g },
    { provider: "litellm", kind: "litellm_gateway_key", classification: "secret", severity: "critical", re: /(?:LITELLM_MASTER_KEY|LITELLM_API_KEY|OPENAI_GATEWAY_KEY|AI_GATEWAY_API_KEY)\s*[:=]\s*["']?([A-Za-z0-9_-]{16,})["']?/gi },
    { provider: "deepseek", kind: "deepseek_api_key", classification: "secret", severity: "critical", re: /DEEPSEEK_API_KEY\s*[:=]\s*["']?(sk-[A-Za-z0-9_-]{20,})["']?/gi },
    { provider: "aws", kind: "aws_access_key_id", classification: "secret", severity: "critical", re: /(?<![A-Z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Z0-9])/g },
    { provider: "github", kind: "github_token", classification: "secret", severity: "critical", re: /(?<![A-Za-z0-9_])(?:ghp_|gho_|ghs_|ghu_|github_pat_)[A-Za-z0-9_]{20,}/g },
    { provider: "slack", kind: "slack_token", classification: "secret", severity: "high", re: /(?<![A-Za-z0-9-])xox[baprs]-[A-Za-z0-9-]{20,}/g },
    { provider: "sendgrid", kind: "sendgrid_api_key", classification: "secret", severity: "high", re: /(?<![A-Za-z0-9_])SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}/g },
    { provider: "resend", kind: "resend_api_key", classification: "secret", severity: "high", re: /(?<![A-Za-z0-9_])re_[A-Za-z0-9_]{24,}/g },
    { provider: "pem", kind: "private_key_pem", classification: "secret", severity: "critical", re: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----/g },
    { provider: "database", kind: "database_url_with_credentials", classification: "secret", severity: "critical", re: /(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis(?:s)?):\/\/[^/\s:@"'`]+:[^/\s@"'`]+@[^/\s"'`]+/gi },

    // Expected public / publishable keys & identifiers (suppressed from secret alerts)
    { provider: "supabase", kind: "supabase_publishable_key", classification: "publishable", severity: "info", re: /(?<![A-Za-z0-9_-])sb_publishable_[A-Za-z0-9_-]{12,}/g },
    { provider: "stripe", kind: "stripe_publishable_key", classification: "publishable", severity: "info", re: /(?<![A-Za-z0-9_])pk_(?:live|test)_[A-Za-z0-9]{16,}/g },
    { provider: "posthog", kind: "posthog_project_key", classification: "publishable", severity: "info", re: /(?<![A-Za-z0-9_])phc_[A-Za-z0-9]{20,}/g },
    { provider: "google_analytics", kind: "ga4_measurement_id", classification: "identifier", severity: "info", re: /(?<![A-Za-z0-9])G-[A-Z0-9]{8,12}(?![A-Za-z0-9])/g },
    { provider: "google_tag_manager", kind: "gtm_container_id", classification: "identifier", severity: "info", re: /(?<![A-Za-z0-9])GTM-[A-Z0-9]{4,8}(?![A-Za-z0-9])/g },
  ];

const JWT_RE = /(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{5,}\.eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*/g;

function lineOf(text: string, offset: number): number {
  let line = 1;
  for (let i = 0; i < offset && i < text.length; i++) if (text[i] === "\n") line++;
  return line;
}

export function scanTextForSecrets(
  name: string,
  content: string,
  source: SecretPatternHit["source"],
  nowMs: number = Date.now(),
): { hits: SecretPatternHit[]; rawValues: string[] } {
  const hits: SecretPatternHit[] = [];
  const rawValues: string[] = [];
  const seen = new Set<string>();

  for (const rule of RULES) {
    rule.re.lastIndex = 0;
    for (let m = rule.re.exec(content); m !== null; m = rule.re.exec(content)) {
      const val = m[1] ?? m[0];
      // Prevent `sk-ant-...`, `sk-or-v1-...`, or gateway keys from double-matching the generic OpenAI `sk-...` rule.
      if (rule.provider === "openai" && (val.startsWith("sk-ant-") || val.startsWith("sk-or-v1-") || val.startsWith("sk-gateway-"))) continue;
      const fp = fingerprint12(val);
      const line = lineOf(content, m.index);
      const dedupeKey = `${fp}:${line}:${rule.kind}`;
      if (seen.has(dedupeKey)) continue;
      seen.add(dedupeKey);
      if (rule.classification === "secret") rawValues.push(val);
      hits.push({
        fingerprint: fp,
        provider: rule.provider,
        kind: rule.kind,
        classification: rule.classification,
        severity: rule.severity,
        length: val.length,
        where: name,
        line,
        source,
      });
    }
  }

  // Classify JWTs using Phase 3's key classifier (separates anon publishable from service_role secret).
  JWT_RE.lastIndex = 0;
  for (let m = JWT_RE.exec(content); m !== null; m = JWT_RE.exec(content)) {
    const val = m[0];
    const info = classifyKey(val, nowMs);
    if (info === null || info.class === "unknown") continue;
    const fp = fingerprint12(val);
    const line = lineOf(content, m.index);
    const isSecret = info.class === "secret";
    const dedupeKey = `${fp}:${line}:jwt`;
    if (seen.has(dedupeKey)) continue;
    seen.add(dedupeKey);
    if (isSecret) rawValues.push(val);
    hits.push({
      fingerprint: fp,
      provider: "supabase",
      kind: isSecret ? `supabase_jwt_${info.role ?? "secret"}` : info.class === "publishable" ? "supabase_anon_jwt" : "supabase_user_jwt",
      classification: isSecret ? "secret" : info.class === "publishable" ? "publishable" : "identifier",
      severity: isSecret ? "critical" : "info",
      length: val.length,
      where: name,
      line,
      source,
    });
  }

  return { hits, rawValues };
}
