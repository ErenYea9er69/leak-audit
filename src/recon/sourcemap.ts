// Source-map check: finds the `sourceMappingURL` a script points at, reads the map, and says what original source it
// hands to a stranger. A map with `sourcesContent` is the application's own source code, comments and all. Pure
// functions; the request for the map is recon.ts's job. The contents of source files never leave memory: callers get them
// to scan for resources and keys, and what is reported is paths and counts.

const TAIL = 4096;
const MAX_SOURCES = 20_000;
const MAX_CONTENT_TOTAL = 8 * 1024 * 1024;

/** The reference in the last 4 KiB of a script: `//# sourceMappingURL=...` (or the older `//@`). */
export function findSourceMapRef(js: string): string | null {
  const tail = js.length > TAIL ? js.slice(js.length - TAIL) : js;
  const i = Math.max(tail.lastIndexOf("//# sourceMappingURL="), tail.lastIndexOf("//@ sourceMappingURL="));
  if (i === -1) return null;
  const rest = tail.slice(i + "//# sourceMappingURL=".length);
  const end = rest.search(/[\s*]/);
  const ref = (end === -1 ? rest : rest.slice(0, end)).trim();
  return ref === "" || ref.length > 4096 ? null : ref;
}

/** Decodes a `data:application/json;base64,...` reference. Null for anything else. */
export function decodeInlineMap(ref: string): string | null {
  const m = /^data:application\/json(?:;charset=[A-Za-z0-9-]{1,20})?;base64,([A-Za-z0-9+/=]{1,12000000})$/.exec(ref);
  if (m === null) return null;
  try {
    return Buffer.from(m[1]!, "base64").toString("utf8");
  } catch {
    return null;
  }
}

export interface ParsedMap {
  version?: number;
  sources: string[];
  /** Original file contents, index-aligned with `sources`. Possibly shorter than `sources` when the map was cut off. */
  contents: (string | null)[];
  hasSourcesContent: boolean;
  /** The text ended before the map did (the 5 MiB read cap): the lists above are what came before the cut. */
  truncated: boolean;
}

/** Reads the string array that starts at `open` (the index of `[`). Strings are decoded with JSON rules. */
function readStringArray(text: string, open: number, maxItems: number, maxBytes: number): { items: (string | null)[]; complete: boolean } {
  const items: (string | null)[] = [];
  let i = open + 1;
  let bytes = 0;
  const n = text.length;
  while (i < n && items.length < maxItems) {
    const c = text[i]!;
    if (c === "]") return { items, complete: true };
    if (c === '"') {
      let j = i + 1;
      while (j < n && text[j] !== '"') j += text[j] === "\\" ? 2 : 1;
      if (j >= n) return { items, complete: false }; // cut inside a string
      let value: string;
      try {
        value = JSON.parse(text.slice(i, j + 1)) as string;
      } catch {
        return { items, complete: false };
      }
      bytes += value.length;
      items.push(bytes <= maxBytes ? value : null);
      i = j + 1;
    } else if (c === "n" && text.startsWith("null", i)) {
      items.push(null);
      i += 4;
    } else i++; // comma, whitespace
  }
  return { items, complete: false };
}

const arrayStart = (text: string, key: string): number => {
  const m = new RegExp(`"${key}"[ \\t\\r\\n]{0,8}:[ \\t\\r\\n]{0,8}\\[`).exec(text);
  return m === null ? -1 : m.index + m[0].length - 1;
};

export function parseSourceMap(text: string): ParsedMap | null {
  if (!/^[ \t\r\n]*\{/.test(text.slice(0, 64))) return null;
  // Whole-document parse first. A cut-off map fails it, and is read array by array instead.
  try {
    const v: unknown = JSON.parse(text);
    if (typeof v === "object" && v !== null && !Array.isArray(v)) {
      const o = v as Record<string, unknown>;
      if (!Array.isArray(o["sources"])) return null;
      const sources = (o["sources"] as unknown[]).slice(0, MAX_SOURCES).map((s) => (typeof s === "string" ? s : ""));
      const raw = Array.isArray(o["sourcesContent"]) ? (o["sourcesContent"] as unknown[]) : null;
      let total = 0;
      const contents = (raw ?? []).slice(0, MAX_SOURCES).map((c) => {
        if (typeof c !== "string") return null;
        total += c.length;
        return total <= MAX_CONTENT_TOTAL ? c : null;
      });
      return { ...(typeof o["version"] === "number" ? { version: o["version"] } : {}), sources, contents, hasSourcesContent: raw !== null && raw.some((c) => typeof c === "string"), truncated: false };
    }
    return null;
  } catch {
    // fall through
  }
  const s0 = arrayStart(text, "sources");
  if (s0 === -1) return null;
  const sources = readStringArray(text, s0, MAX_SOURCES, 0).items.map((s) => s ?? "");
  const c0 = arrayStart(text, "sourcesContent");
  const contents = c0 === -1 ? [] : readStringArray(text, c0, MAX_SOURCES, MAX_CONTENT_TOTAL).items;
  return { sources, contents, hasSourcesContent: c0 !== -1, truncated: true };
}

export type SourceParty = "first" | "third" | "tooling";

export interface SourceFile {
  /** Path as it should appear in a report: no leading `../`, no username. */
  path: string;
  party: SourceParty;
}

/** Normalises a map's source path for reporting and classifies it. Home directories lose their user name. */
export function describeSource(raw: string): SourceFile {
  let p = raw.replace(/\\/g, "/");
  const tooling = p.startsWith("\u0000") || /^(?:vite|webpack|rollup|\(webpack\)|turbopack|next)\b\/?/i.test(p.replace(/^[a-z]+:\/\/\/?/i, "")) && !p.includes("/src/");
  p = p.replace(/^[a-z][a-z0-9+.-]{1,12}:\/\/+/i, "").replace(/^(?:\.\.?\/)+/, "").replace(/^\u0000/, "");
  p = p.replace(/^(\/?(?:Users|home))\/[^/]+\//i, "$1/[user]/").replace(/^([A-Za-z]:\/Users)\/[^/]+\//i, "$1/[user]/");
  if (p.length > 300) p = p.slice(0, 300);
  const third = /(?:^|\/)node_modules\//.test(p);
  return { path: p, party: third ? "third" : tooling ? "tooling" : "first" };
}

/** True when a path carries a developer's home directory, which a map should not contain. */
export function leaksHomeDir(raw: string): boolean {
  return /(?:^|\/|[a-z]:\/)(?:Users|home)\/[^/]+\//i.test(raw.replace(/\\/g, "/").replace(/^[a-z][a-z0-9+.-]{1,12}:\/\/+/i, ""));
}
