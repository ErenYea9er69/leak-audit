import type { z } from "zod";
import type { GuardOptions } from "../guard.js";
import type { SessionAuthState, VerifiedScopeSummary } from "../security/auth-context.js";

export interface McpToolAnnotations {
  readOnlyHint: boolean;
  destructiveHint: boolean;
  idempotentHint: boolean;
  openWorldHint?: boolean;
}

export interface McpToolErrorPayload {
  ok: false;
  error: {
    code: string;
    exitCode: number;
    message: string;
    retryable: boolean;
    suggestion?: string;
    details?: Record<string, unknown>;
  };
}

export interface McpToolContentItem {
  type: "text";
  text: string;
}

export interface McpToolResult {
  content: McpToolContentItem[];
  structuredContent?: Record<string, unknown>;
  isError: boolean;
}

export interface McpToolContext {
  sessionAuth: SessionAuthState;
  defaultScopePath?: string;
  boundScopeSummary?: VerifiedScopeSummary;
  bindScope(summary: VerifiedScopeSummary): void;
  guardOptions?: GuardOptions;
  onProgress?: (event: McpProgressEvent) => void;
  callTool(name: string, args: Record<string, unknown>, meta?: Record<string, unknown>): Promise<McpToolResult>;
  listToolDescriptors(): McpToolDescriptor[];
}

export interface McpProgressEvent {
  level: "debug" | "info" | "warning" | "error";
  logger: string;
  message: string;
  data?: Record<string, unknown>;
}

export interface McpToolDescriptor {
  name: string;
  title: string;
  description: string;
  inputSchema: Record<string, unknown>;
  annotations: McpToolAnnotations;
}

export interface McpToolDefinition<TSchema extends z.ZodType = z.ZodType> {
  name: string;
  title: string;
  description: string;
  schema: TSchema;
  annotations: McpToolAnnotations;
  requiresSessionAuth: boolean;
  execute(args: z.infer<TSchema>, ctx: McpToolContext): Promise<Record<string, unknown>>;
}

export interface McpServerOptions {
  requireAuth?: boolean;
  authTokenEnv?: string;
  defaultScopePath?: string;
  guardOptions?: GuardOptions;
  env?: NodeJS.ProcessEnv;
}

export const NON_RETRYABLE_ERROR_CODES = new Set<string>([
  "SCOPE_NOT_FOUND",
  "SCOPE_INVALID",
  "AUTHORIZATION_MISSING",
  "WINDOW_NOT_OPEN",
  "WINDOW_EXPIRED",
  "PLATFORM_BLOCKED",
  "ACTION_NOT_ALLOWED",
  "KILL_SWITCH",
  "REDACTION_FAILED",
  "LEDGER_CORRUPT",
]);
