import { z } from "zod";
import { AuthorizationMissingError, TransportError } from "../errors.js";

export const AgentDecisionSchema = z.strictObject({
  thought: z.string().min(1).max(2000),
  status: z.enum(["continue", "stop"]),
  sufficiency: z.enum(["sufficient", "partial", "insufficient"]),
  needsMoreInfo: z.boolean(),
  reason: z.string().min(1).max(1500),
  nextAction: z
    .strictObject({
      tool: z.string().min(1).max(128),
      arguments: z.record(z.string(), z.unknown()),
      isRetryWithAdjustedParams: z.boolean().default(false),
    })
    .nullable()
    .optional(),
  finalSummary: z.string().min(1).max(8000).nullable().optional(),
}).superRefine((d, ctx) => {
  if (d.status === "continue" && !d.nextAction) {
    ctx.addIssue({ code: "custom", path: ["nextAction"], message: "nextAction is required when status is 'continue'" });
  }
  if (d.status === "stop" && (!d.finalSummary || d.finalSummary.trim() === "")) {
    ctx.addIssue({ code: "custom", path: ["finalSummary"], message: "finalSummary is required when status is 'stop'" });
  }
});

export type AgentDecision = z.infer<typeof AgentDecisionSchema>;

export interface LlmMessage {
  role: "system" | "user" | "assistant";
  content: string;
}

export interface LlmProviderConfig {
  provider: "openai-compatible" | "anthropic";
  baseUrl: string;
  apiKey: string;
  model: string;
  timeoutMs?: number;
}

export interface LlmResponse {
  rawText: string;
  model: string;
  usage?: {
    promptTokens?: number;
    completionTokens?: number;
    totalTokens?: number;
  };
}

export interface LlmClient {
  readonly provider: string;
  readonly model: string;
  complete(messages: readonly LlmMessage[]): Promise<LlmResponse>;
}

export interface ResolveLlmOptions {
  model?: string;
  baseUrl?: string;
  apiKeyEnv?: string;
  env?: NodeJS.ProcessEnv;
  timeoutMs?: number;
}

export function resolveLlmConfig(opts: ResolveLlmOptions = {}): LlmProviderConfig {
  const env = opts.env ?? process.env;
  const timeoutMs = opts.timeoutMs ?? 60_000;

  if (opts.apiKeyEnv !== undefined) {
    const key = env[opts.apiKeyEnv]?.trim();
    if (!key) {
      throw new AuthorizationMissingError(`LLM API key env var ${opts.apiKeyEnv} is empty`);
    }
    const baseUrl = (opts.baseUrl ?? env["LLM_BASE_URL"] ?? "https://api.openai.com/v1").replace(/\/+$/, "");
    const model = opts.model ?? env["LLM_MODEL"] ?? "gpt-4o-mini";
    return { provider: "openai-compatible", baseUrl, apiKey: key, model, timeoutMs };
  }

  const genericKey = env["LLM_API_KEY"]?.trim();
  if (genericKey) {
    const baseUrl = (opts.baseUrl ?? env["LLM_BASE_URL"] ?? "https://api.openai.com/v1").replace(/\/+$/, "");
    const model = opts.model ?? env["LLM_MODEL"] ?? "gpt-4o-mini";
    return { provider: "openai-compatible", baseUrl, apiKey: genericKey, model, timeoutMs };
  }

  const groqKey = env["GROQ_API_KEY"]?.trim();
  if (groqKey) {
    return {
      provider: "openai-compatible",
      baseUrl: (opts.baseUrl ?? "https://api.groq.com/openai/v1").replace(/\/+$/, ""),
      apiKey: groqKey,
      model: opts.model ?? env["LLM_MODEL"] ?? "qwen/qwen3.8-27b",
      timeoutMs,
    };
  }

  const openAiKey = env["OPENAI_API_KEY"]?.trim();
  if (openAiKey) {
    return {
      provider: "openai-compatible",
      baseUrl: (opts.baseUrl ?? "https://api.openai.com/v1").replace(/\/+$/, ""),
      apiKey: openAiKey,
      model: opts.model ?? env["LLM_MODEL"] ?? "gpt-4o-mini",
      timeoutMs,
    };
  }

  const openRouterKey = env["OPENROUTER_API_KEY"]?.trim();
  if (openRouterKey) {
    return {
      provider: "openai-compatible",
      baseUrl: (opts.baseUrl ?? "https://openrouter.ai/api/v1").replace(/\/+$/, ""),
      apiKey: openRouterKey,
      model: opts.model ?? env["LLM_MODEL"] ?? "openai/gpt-4o-mini",
      timeoutMs,
    };
  }

  const anthropicKey = env["ANTHROPIC_API_KEY"]?.trim();
  if (anthropicKey) {
    return {
      provider: "anthropic",
      baseUrl: (opts.baseUrl ?? "https://api.anthropic.com").replace(/\/+$/, ""),
      apiKey: anthropicKey,
      model: opts.model ?? env["LLM_MODEL"] ?? "claude-3-5-sonnet-latest",
      timeoutMs,
    };
  }

  const geminiKey = env["GEMINI_API_KEY"]?.trim();
  if (geminiKey) {
    return {
      provider: "openai-compatible",
      baseUrl: (opts.baseUrl ?? "https://generativelanguage.googleapis.com/v1beta/openai").replace(/\/+$/, ""),
      apiKey: geminiKey,
      model: opts.model ?? env["LLM_MODEL"] ?? "gemini-2.5-flash",
      timeoutMs,
    };
  }

  throw new AuthorizationMissingError(
    "No LLM API key configured for the AI execution layer. Set LLM_API_KEY, GROQ_API_KEY, OPENAI_API_KEY, OPENROUTER_API_KEY, ANTHROPIC_API_KEY, or GEMINI_API_KEY.",
  );
}

export function createLlmClient(config: LlmProviderConfig, fetchImpl: typeof fetch = fetch): LlmClient {
  return {
    provider: config.provider,
    model: config.model,
    async complete(messages: readonly LlmMessage[]): Promise<LlmResponse> {
      const timeoutMs = config.timeoutMs ?? 60_000;
      if (config.provider === "anthropic") {
        const system = messages.filter((m) => m.role === "system").map((m) => m.content).join("\n\n");
        const chat = messages.filter((m) => m.role !== "system").map((m) => ({ role: m.role, content: m.content }));
        let res: Response;
        try {
          res = await fetchImpl(`${config.baseUrl}/v1/messages`, {
            method: "POST",
            headers: {
              "content-type": "application/json",
              "x-api-key": config.apiKey,
              "anthropic-version": "2023-06-01",
            },
            body: JSON.stringify({
              model: config.model,
              max_tokens: 1600,
              temperature: 0,
              ...(system ? { system } : {}),
              messages: chat,
            }),
            signal: AbortSignal.timeout(timeoutMs),
          });
        } catch (e) {
          throw new TransportError(`LLM request failed: ${(e as Error).message}`);
        }
        if (!res.ok) {
          throw new TransportError(`LLM provider returned HTTP ${res.status}`);
        }
        const json = (await res.json()) as {
          content?: { type: string; text?: string }[];
          model?: string;
          usage?: { input_tokens?: number; output_tokens?: number };
        };
        const rawText = json.content?.find((c) => c.type === "text")?.text ?? "";
        if (!rawText) throw new TransportError("LLM provider returned an empty response");
        return {
          rawText,
          model: json.model ?? config.model,
          usage: {
            ...(json.usage?.input_tokens !== undefined ? { promptTokens: json.usage.input_tokens } : {}),
            ...(json.usage?.output_tokens !== undefined ? { completionTokens: json.usage.output_tokens } : {}),
            totalTokens: (json.usage?.input_tokens ?? 0) + (json.usage?.output_tokens ?? 0),
          },
        };
      }

      let res!: Response;
      for (let rateAttempt = 0; rateAttempt <= 3; rateAttempt++) {
        try {
          res = await fetchImpl(`${config.baseUrl}/chat/completions`, {
            method: "POST",
            headers: {
              "content-type": "application/json",
              authorization: `Bearer ${config.apiKey}`,
            },
            body: JSON.stringify({
              model: config.model,
              temperature: 0,
              max_tokens: 900,
              response_format: { type: "json_object" },
              messages,
            }),
            signal: AbortSignal.timeout(timeoutMs),
          });
        } catch (e) {
          throw new TransportError(`LLM request failed: ${(e as Error).message}`);
        }
        if (res.status !== 429 || rateAttempt === 3) break;
        const retryAfterSec = Number(res.headers.get("retry-after"));
        const waitMs = Number.isFinite(retryAfterSec) && retryAfterSec > 0
          ? Math.min(retryAfterSec * 1000, 15_000)
          : 4000 * (rateAttempt + 1);
        await new Promise<void>((r) => setTimeout(r, waitMs));
      }
      if (!res.ok) {
        const bodyText = await res.text().catch(() => "");
        const hint = res.status === 400 && /response_format/i.test(bodyText)
          ? " (provider rejected response_format=json_object)"
          : "";
        throw new TransportError(`LLM provider returned HTTP ${res.status}${hint}`);
      }
      const json = (await res.json()) as {
        model?: string;
        choices?: { message?: { content?: string | null } }[];
        usage?: { prompt_tokens?: number; completion_tokens?: number; total_tokens?: number };
      };
      const rawText = json.choices?.[0]?.message?.content ?? "";
      if (!rawText) throw new TransportError("LLM provider returned an empty choice content");
      return {
        rawText,
        model: json.model ?? config.model,
        ...(json.usage !== undefined
          ? {
              usage: {
                ...(json.usage.prompt_tokens !== undefined ? { promptTokens: json.usage.prompt_tokens } : {}),
                ...(json.usage.completion_tokens !== undefined ? { completionTokens: json.usage.completion_tokens } : {}),
                ...(json.usage.total_tokens !== undefined ? { totalTokens: json.usage.total_tokens } : {}),
              },
            }
          : {}),
      };
    },
  };
}

export function extractJsonObject(raw: string): unknown {
  const trimmed = raw.trim();
  try {
    return JSON.parse(trimmed);
  } catch {
    // Strip markdown code fence if the model wrapped the JSON object.
    const fenced = /```(?:json)?\s*([\s\S]*?)```/i.exec(trimmed);
    if (fenced?.[1]) {
      return JSON.parse(fenced[1].trim());
    }
    const first = trimmed.indexOf("{");
    const last = trimmed.lastIndexOf("}");
    if (first >= 0 && last > first) {
      return JSON.parse(trimmed.slice(first, last + 1));
    }
    throw new Error("no JSON object found in model output");
  }
}

export function parseAgentDecision(rawText: string): AgentDecision {
  let parsed: unknown;
  try {
    parsed = extractJsonObject(rawText);
  } catch (e) {
    throw new TransportError(`AI returned invalid JSON decision: ${(e as Error).message}`);
  }
  const checked = AgentDecisionSchema.safeParse(parsed);
  if (!checked.success) {
    const details = checked.error.issues.map((i) => `${i.path.join(".") || "(root)"}: ${i.message}`).join("; ");
    throw new TransportError(`AI decision failed schema validation: ${details}`);
  }
  return checked.data;
}
