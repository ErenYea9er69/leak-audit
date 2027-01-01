import { UsageError } from "../errors.js";
import { createRedactor } from "../redact.js";
import { createSessionAuth, type VerifiedScopeSummary } from "../security/auth-context.js";
import { VERSION } from "../version.js";
import { buildBigModeTools, formatToolError, toMcpToolDescriptor } from "./tools.js";
import type {
  McpProgressEvent,
  McpServerOptions,
  McpToolContext,
  McpToolDefinition,
  McpToolDescriptor,
  McpToolResult,
} from "./types.js";

const SUPPORTED_PROTOCOL_VERSIONS = ["2025-03-26", "2024-11-05"] as const;
const MAX_FRAME_BYTES = 16 * 1024 * 1024;

function redactDeep(value: unknown, redactor: ReturnType<typeof createRedactor>, depth = 0, key?: string): unknown {
  if (depth > 25) return "[TRUNCATED_DEPTH]";
  if (typeof value === "string") {
    if (key === "sha256" && /^[0-9a-f]{64}$/i.test(value)) return value;
    return redactor.text(value);
  }
  if (Array.isArray(value)) return value.map((item) => redactDeep(item, redactor, depth + 1));
  if (typeof value === "object" && value !== null) {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out[k] = redactDeep(v, redactor, depth + 1, k);
    }
    return out;
  }
  return value;
}

interface JsonRpcRequest {
  jsonrpc: "2.0";
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

interface JsonRpcResponse {
  jsonrpc: "2.0";
  id: string | number | null;
  result?: unknown;
  error?: { code: number; message: string; data?: unknown };
}

export interface BigModeMcpEngine {
  readonly serverInfo: { name: string; version: string };
  listTools(): McpToolDescriptor[];
  callTool(name: string, rawArgs: unknown, meta?: Record<string, unknown>): Promise<McpToolResult>;
  handleRpc(request: JsonRpcRequest): Promise<JsonRpcResponse | null>;
}

export function createBigModeMcpEngine(
  opts: McpServerOptions = {},
  onNotification?: (method: string, params: Record<string, unknown>) => void,
): BigModeMcpEngine {
  const sessionAuth = createSessionAuth({
    ...(opts.requireAuth !== undefined ? { requireAuth: opts.requireAuth } : {}),
    ...(opts.authTokenEnv !== undefined ? { authTokenEnv: opts.authTokenEnv } : {}),
    ...(opts.env !== undefined ? { env: opts.env } : {}),
  });
  const redactor = createRedactor();
  const tools = buildBigModeTools();
  const toolMap = new Map<string, McpToolDefinition>(tools.map((t) => [t.name, t]));
  const descriptors = tools.map(toMcpToolDescriptor);
  let boundScopeSummary: VerifiedScopeSummary | undefined;
  let logLevel: "debug" | "info" | "warning" | "error" = "info";
  const levelRank = { debug: 0, info: 1, warning: 2, error: 3 } as const;

  const emitProgress = (event: McpProgressEvent): void => {
    if (levelRank[event.level] < levelRank[logLevel]) return;
    onNotification?.("notifications/message", {
      level: event.level,
      logger: event.logger,
      data: {
        message: redactor.text(event.message),
        ...(event.data !== undefined ? { details: event.data } : {}),
      },
    });
  };

  const makeContext = (): McpToolContext => ({
    sessionAuth,
    ...(opts.defaultScopePath !== undefined ? { defaultScopePath: opts.defaultScopePath } : {}),
    ...(boundScopeSummary !== undefined ? { boundScopeSummary } : {}),
    bindScope(summary: VerifiedScopeSummary) {
      boundScopeSummary = summary;
    },
    ...(opts.guardOptions !== undefined ? { guardOptions: opts.guardOptions } : {}),
    onProgress: emitProgress,
    listToolDescriptors: () => descriptors,
    callTool: (name, args, meta) => callTool(name, args, meta),
  });

  async function callTool(
    name: string,
    rawArgs: unknown,
    meta?: Record<string, unknown>,
  ): Promise<McpToolResult> {
    const tool = toolMap.get(name);
    if (tool === undefined) {
      return formatToolError(new UsageError(`Unknown MCP tool: ${name}. Available tools: ${tools.map((t) => t.name).join(", ")}`));
    }

    try {
      // Authenticate MCP session before validating arguments or executing tool logic.
      if (tool.requiresSessionAuth && sessionAuth.authRequired && !sessionAuth.authenticated) {
        const metaToken = typeof meta?.["authorization"] === "string"
          ? meta["authorization"]
          : typeof meta?.["authToken"] === "string"
            ? meta["authToken"]
            : undefined;
        sessionAuth.verify(metaToken);
      } else if (meta && (typeof meta["authorization"] === "string" || typeof meta["authToken"] === "string")) {
        const candidate = typeof meta["authorization"] === "string" ? meta["authorization"] : (meta["authToken"] as string);
        sessionAuth.verify(candidate);
      }

      const parsed = tool.schema.safeParse(rawArgs ?? {});
      if (!parsed.success) {
        const issues = parsed.error.issues.map((i) => `${i.path.join(".") || "(root)"}: ${i.message}`).join("; ");
        throw new UsageError(`Invalid arguments for tool "${name}": ${issues}`);
      }

      const output = await tool.execute(parsed.data, makeContext());
      const cleanStructured = redactDeep(output, redactor) as Record<string, unknown>;
      const redactedJson = JSON.stringify(cleanStructured, null, 2);
      return {
        content: [{ type: "text", text: redactedJson }],
        structuredContent: cleanStructured,
        isError: false,
      };
    } catch (err) {
      return formatToolError(err);
    }
  }

  const serverInfo = { name: "stranger-test-big-mode", version: VERSION };

  async function handleRpc(req: JsonRpcRequest): Promise<JsonRpcResponse | null> {
    const isNotification = req.id === undefined;
    const id = req.id ?? null;

    if (req.jsonrpc !== "2.0" || typeof req.method !== "string") {
      return { jsonrpc: "2.0", id, error: { code: -32600, message: "Invalid JSON-RPC 2.0 request" } };
    }

    if (req.method === "notifications/initialized" || req.method === "notifications/cancelled") {
      return null;
    }

    if (req.method === "ping") {
      return isNotification ? null : { jsonrpc: "2.0", id, result: {} };
    }

    if (req.method === "initialize") {
      const params = req.params ?? {};
      const requestedVersion = typeof params["protocolVersion"] === "string" ? params["protocolVersion"] : undefined;
      const protocolVersion = requestedVersion && (SUPPORTED_PROTOCOL_VERSIONS as readonly string[]).includes(requestedVersion)
        ? requestedVersion
        : SUPPORTED_PROTOCOL_VERSIONS[0];

      // Optional initialize-time auth handshake via params._meta.authorization or params._meta.authToken
      const meta = (params["_meta"] ?? {}) as Record<string, unknown>;
      const initToken = typeof meta["authorization"] === "string"
        ? meta["authorization"]
        : typeof meta["authToken"] === "string"
          ? meta["authToken"]
          : undefined;
      if (initToken !== undefined) {
        try {
          sessionAuth.verify(initToken);
        } catch (e) {
          return {
            jsonrpc: "2.0",
            id,
            error: { code: -32001, message: (e as Error).message, data: { code: "AUTHORIZATION_MISSING" } },
          };
        }
      }

      return {
        jsonrpc: "2.0",
        id,
        result: {
          protocolVersion,
          capabilities: {
            tools: { listChanged: false },
            logging: {},
          },
          serverInfo,
          instructions:
            "stranger-test Big Mode MCP server. Only Big Mode is supported. Every target-touching tool requires a real, validated owner-approved scope.json (open window, no STOP kill file). Set STRANGER_TEST_MCP_TOKEN for operator session authentication.",
        },
      };
    }

    if (req.method === "logging/setLevel") {
      const lvl = req.params?.["level"];
      if (lvl === "debug" || lvl === "info" || lvl === "warning" || lvl === "error") {
        logLevel = lvl;
      }
      return isNotification ? null : { jsonrpc: "2.0", id, result: {} };
    }

    if (req.method === "tools/list") {
      return isNotification ? null : { jsonrpc: "2.0", id, result: { tools: descriptors } };
    }

    if (req.method === "tools/call") {
      const params = req.params ?? {};
      const toolName = params["name"];
      if (typeof toolName !== "string" || toolName.length === 0) {
        return { jsonrpc: "2.0", id, error: { code: -32602, message: "tools/call requires a non-empty string params.name" } };
      }
      const meta = (typeof params["_meta"] === "object" && params["_meta"] !== null ? params["_meta"] : undefined) as Record<string, unknown> | undefined;
      const result = await callTool(toolName, params["arguments"], meta);
      return isNotification ? null : { jsonrpc: "2.0", id, result };
    }

    if (isNotification) return null;
    return { jsonrpc: "2.0", id, error: { code: -32601, message: `Method not found: ${req.method}` } };
  }

  return { serverInfo, listTools: () => descriptors, callTool, handleRpc };
}

/**
 * Start the Big Mode MCP server over stdio.
 * Automatically supports both newline-delimited JSON (MCP standard stdio) and Content-Length framing.
 */
export async function runMcpStdioServer(
  opts: McpServerOptions = {},
  input: NodeJS.ReadableStream = process.stdin,
  output: NodeJS.WritableStream = process.stdout,
): Promise<void> {
  let framing: "ndjson" | "content-length" | null = null;

  const writeMessage = (payload: unknown): void => {
    const json = JSON.stringify(payload);
    if (framing === "content-length") {
      const bytes = Buffer.byteLength(json, "utf8");
      output.write(`Content-Length: ${bytes}\r\n\r\n${json}`);
    } else {
      output.write(`${json}\n`);
    }
  };

  const engine = createBigModeMcpEngine(opts, (method, params) => {
    writeMessage({ jsonrpc: "2.0", method, params });
  });

  let buffer = Buffer.alloc(0);
  let queue: Promise<void> = Promise.resolve();

  const dispatchRaw = (rawJson: string): void => {
    queue = queue.then(async () => {
      let msg: JsonRpcRequest;
      try {
        msg = JSON.parse(rawJson) as JsonRpcRequest;
      } catch (e) {
        writeMessage({ jsonrpc: "2.0", id: null, error: { code: -32700, message: `Parse error: ${(e as Error).message}` } });
        return;
      }
      const response = await engine.handleRpc(msg);
      if (response !== null) writeMessage(response);
    }).catch((e: unknown) => {
      process.stderr.write(`mcp internal error: ${(e as Error).message}\n`);
    });
  };

  await new Promise<void>((resolveDone) => {
    input.on("data", (chunk: Buffer | string) => {
      const piece = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, "utf8");
      buffer = Buffer.concat([buffer, piece]);
      if (buffer.length > MAX_FRAME_BYTES) {
        writeMessage({ jsonrpc: "2.0", id: null, error: { code: -32600, message: "Frame exceeds maximum allowed size" } });
        buffer = Buffer.alloc(0);
        return;
      }

      for (;;) {
        const asText = buffer.toString("utf8");
        if (/^Content-Length:\s*\d+/i.test(asText)) {
          framing = "content-length";
          const headerEnd = buffer.indexOf("\r\n\r\n");
          const altHeaderEnd = headerEnd >= 0 ? headerEnd : buffer.indexOf("\n\n");
          const sepLen = headerEnd >= 0 ? 4 : 2;
          if (altHeaderEnd < 0) break;
          const headerStr = buffer.subarray(0, altHeaderEnd).toString("ascii");
          const match = /Content-Length:\s*(\d+)/i.exec(headerStr);
          if (!match) {
            buffer = buffer.subarray(altHeaderEnd + sepLen);
            continue;
          }
          const length = Number(match[1]);
          if (length > MAX_FRAME_BYTES) {
            writeMessage({ jsonrpc: "2.0", id: null, error: { code: -32600, message: "Frame exceeds maximum allowed size" } });
            buffer = Buffer.alloc(0);
            break;
          }
          const bodyStart = altHeaderEnd + sepLen;
          if (buffer.length < bodyStart + length) break;
          const body = buffer.subarray(bodyStart, bodyStart + length).toString("utf8");
          buffer = buffer.subarray(bodyStart + length);
          dispatchRaw(body);
          continue;
        }

        const nl = buffer.indexOf(0x0a);
        if (nl < 0) break;
        const line = buffer.subarray(0, nl).toString("utf8").trim();
        buffer = buffer.subarray(nl + 1);
        if (line === "") continue;
        framing ??= "ndjson";
        dispatchRaw(line);
      }
    });

    input.on("end", () => {
      void queue.then(() => resolveDone());
    });
    input.on("close", () => {
      void queue.then(() => resolveDone());
    });
  });
}
