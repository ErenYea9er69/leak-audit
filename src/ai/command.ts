import { readFileSync, renameSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { ExitCode, UsageError } from "../errors.js";
import { runAiAudit, summarizeAi } from "./checks.js";
import type { McpServerSnapshot } from "./types.js";

export const AI_USAGE = `  stranger-test ai <scope.json> [--mcp <mcp-snapshot.json>] [--source <f>] [--out <file>]`;

export const AI_DESCRIPTION = `ai        Static AI & MCP security audit (unauthenticated/write tools, OAuth DCR, tool-description poisoning,
          raw-HTML output sinks, missing auth/quota hints). Maps findings to OWASP LLM/Agentic Top 10 2026.`;

export async function aiCommand(
  scopePath: string,
  args: string[],
  say: (line: string) => void = (line) => void process.stdout.write(`${line}\n`),
): Promise<number> {
  const mcpServers: McpServerSnapshot[] = [];
  const sourceFiles: { name: string; content: string }[] = [];
  let outPath: string | undefined;

  for (let i = 0; i < args.length; i++) {
    const f = args[i]!;
    if (f === "--mcp") {
      const p = args[++i];
      if (!p) throw new UsageError("--mcp needs a JSON file path");
      try {
        const parsed = JSON.parse(readFileSync(resolve(p), "utf8")) as McpServerSnapshot | McpServerSnapshot[];
        if (Array.isArray(parsed)) mcpServers.push(...parsed);
        else mcpServers.push(parsed);
      } catch (e) {
        throw new UsageError(`cannot read MCP snapshot ${p}: ${(e as Error).message}`);
      }
    } else if (f === "--source") {
      const p = args[++i];
      if (!p) throw new UsageError("--source needs a file path");
      try {
        sourceFiles.push({ name: p, content: readFileSync(resolve(p), "utf8") });
      } catch (e) {
        throw new UsageError(`cannot read source file ${p}: ${(e as Error).message}`);
      }
    } else if (f === "--out") {
      const p = args[++i];
      if (!p) throw new UsageError("--out needs a file path");
      outPath = resolve(p);
    } else throw new UsageError(`unknown option for ai: ${f}`);
  }

  const report = runAiAudit({ mcpServers, sourceFiles });
  const target = outPath ?? `${resolve(scopePath)}.ai.json`;
  const tmp = `${target}.${process.pid}.tmp`;
  writeFileSync(tmp, `${JSON.stringify(report, null, 2)}\n`, { mode: 0o600 });
  renameSync(tmp, target);

  say(summarizeAi(report));
  say(`written           ${target}`);
  return ExitCode.OK;
}
