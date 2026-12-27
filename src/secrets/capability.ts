// Opt-in key capability metadata descriptor.
// Judges a detected key by what it can ACTUALLY read, run, or spend — not just its prefix.
// Does NOT send any provider validation request unless the caller explicitly executes the descriptor.

export interface KeyCapabilitySpec {
  kind: string;
  provider: string;
  riskSummary: string;
  blastRadius: "billing" | "data_admin" | "data_scoped" | "public_by_design" | "unknown";
  safeMetadataCheck?: {
    method: "GET";
    urlTemplate: string;
    note: string;
  };
}

const CAPABILITIES: readonly KeyCapabilitySpec[] = [
  {
    kind: "google_api_key_check_gemini_capability",
    provider: "google",
    blastRadius: "billing",
    riskSummary: "A public Google API key (AIza...) becomes spendable if the Gemini / Generative Language API is enabled on the GCP project.",
    safeMetadataCheck: {
      method: "GET",
      urlTemplate: "https://generativelanguage.googleapis.com/v1beta/models?key=<REDACTED>",
      note: "Opt-in single metadata GET (lists model names, zero inference spend) to test if Gemini is enabled for this key.",
    },
  },
  {
    kind: "supabase_publishable_key",
    provider: "supabase",
    blastRadius: "public_by_design",
    riskSummary: "Public by design — NOT a secret finding by itself. Harm depends strictly on whether RLS/grants expose private tables.",
  },
  {
    kind: "supabase_secret_key",
    provider: "supabase",
    blastRadius: "data_admin",
    riskSummary: "Bypasses Row Level Security completely. Full read/write/delete control over the database and Storage.",
  },
  {
    kind: "openai_api_key",
    provider: "openai",
    blastRadius: "billing",
    riskSummary: "Can consume inference budget (LLMjacking) and access files/assistants/embeddings owned by the org.",
    safeMetadataCheck: {
      method: "GET",
      urlTemplate: "https://api.openai.com/v1/models",
      note: "Opt-in single metadata GET with Authorization header (lists models, zero token spend).",
    },
  },
  {
    kind: "anthropic_api_key",
    provider: "anthropic",
    blastRadius: "billing",
    riskSummary: "Can run paid inference calls billed to the owner's account.",
  },
  {
    kind: "openrouter_api_key",
    provider: "openrouter",
    blastRadius: "billing",
    riskSummary: "Can invoke paid upstream models via OpenRouter credit balance.",
    safeMetadataCheck: {
      method: "GET",
      urlTemplate: "https://openrouter.ai/api/v1/auth/key",
      note: "Opt-in single metadata GET returning key label and spend limit metadata.",
    },
  },
  {
    kind: "stripe_secret_key_live",
    provider: "stripe",
    blastRadius: "data_admin",
    riskSummary: "Full live payment, customer, refund, and subscription control.",
  },
  {
    kind: "stripe_publishable_key",
    provider: "stripe",
    blastRadius: "public_by_design",
    riskSummary: "Public by design for Stripe Checkout / Elements.",
  },
];

const BY_KIND = new Map(CAPABILITIES.map((c) => [c.kind, c]));

export function describeKeyCapability(kind: string): KeyCapabilitySpec {
  return (
    BY_KIND.get(kind) ?? {
      kind,
      provider: "unknown",
      blastRadius: "unknown",
      riskSummary: "Verify scope, permissions, and billing capability manually in the provider console.",
    }
  );
}
