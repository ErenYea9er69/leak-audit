import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";

export const REAL = fileURLToPath(new URL("../../test/real/", import.meta.url));
const NOW = Date.parse("2026-12-20T12:00:00Z");
export const read = (rel: string): string => readFileSync(join(REAL, rel), "utf8");

export function walk(dir: string, out: string[] = []): string[] {
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) walk(p, out);
    else if (/\.(?:tsx?|jsx?)$/.test(name)) out.push(p);
  }
  return out;
}

/** What the code names, according to the TypeScript parser and no regular expression. */
export function astResources(files: string[]): Set<string> {
  const found = new Set<string>();
  for (const file of files) astResourcesOfText(file, readFileSync(file, "utf8"), found);
  return found;
}

export function astResourcesOfText(file: string, text: string, found: Set<string> = new Set()): Set<string> {
  const kind = file.endsWith("x") ? (file.endsWith(".tsx") ? ts.ScriptKind.TSX : ts.ScriptKind.JSX) : file.endsWith(".ts") ? ts.ScriptKind.TS : ts.ScriptKind.JS;
  const sf = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true, kind);
  const visit = (n: ts.Node): void => {
    if (ts.isCallExpression(n) && ts.isPropertyAccessExpression(n.expression)) {
      const method = n.expression.name.text;
      const recv = n.expression.expression;
      let arg: ts.Node | undefined = n.arguments[0];
      // The real code writes .from('t' as any) and .from("t" as never): look through casts and parentheses.
      while (arg !== undefined && (ts.isAsExpression(arg) || ts.isParenthesizedExpression(arg) || ts.isSatisfiesExpression(arg) || ts.isNonNullExpression(arg))) arg = arg.expression;
      const lit = arg !== undefined && (ts.isStringLiteral(arg) || ts.isNoSubstitutionTemplateLiteral(arg)) ? arg.text : null;
      if (lit !== null) {
        if (method === "from" && !(ts.isIdentifier(recv) && ["Array", "Buffer", "Object", "Uint8Array"].includes(recv.text))) {
          const isStorage = ts.isPropertyAccessExpression(recv) && recv.name.text === "storage";
          found.add(`${isStorage ? "bucket" : "table"}:${lit}`);
        } else if (method === "rpc") found.add(`rpc:${lit}`);
        else if (method === "invoke" && ts.isPropertyAccessExpression(recv) && recv.name.text === "functions") found.add(`edge_function:${lit}`);
      }
    }
    ts.forEachChild(n, visit);
  };
  visit(sf);
  return found;
}

