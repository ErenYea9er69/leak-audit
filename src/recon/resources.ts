// Resource enumerator: which tables, buckets, RPC functions, Edge Functions and Firestore collections the app's own code
// names. This is what the anonymous checks of the next section are pointed at, and it is deliberately static: since
// 2025 the PostgREST OpenAPI root (`/rest/v1/`) answers 403 to a publishable key (Supabase self-hosting docs, "New API
// keys"), so a stranger cannot list the tables and the audit has to use the names the app itself contains.
//
// Pure functions over text (a bundle, or the original source a source map hands back). Linear: every quantifier is
// bounded, nothing nests. A name found here is a claim about the code, not about the database: whether the table
// exists or answers an anonymous request is for the next section to prove.

export type ResourceKind =
  | "table"
  | "bucket"
  | "rpc"
  | "edge_function"
  | "realtime_table"
  | "firestore_collection"
  | "firebase_storage_path";

export interface ResourceHit {
  kind: ResourceKind;
  name: string;
  /** Postgres schema when the call says `.schema("x")`. */
  schema?: string;
  /**
   * "call": a client call such as `.from("t").select()`. "path": a REST path string such as `/rest/v1/t`.
   * "embed": a table the code names only inside a select string, `.select("*, order_items(*)")`. A stranger can ask for
   * such a table directly at `/rest/v1/order_items`, so it needs the same anonymous check as any other table.
   */
  via: "call" | "path" | "embed";
  /** Method that follows `.from(...)`: select, insert, update, upsert, delete for tables; upload, getPublicUrl, ... for buckets. */
  op?: string;
  offset: number;
}

const MAX_HITS = 3000;
const WS = "[ \\t\\r\\n]";

const TABLE_OPS = new Set(["select", "insert", "update", "upsert", "delete"]);
const BUCKET_OPS = new Set(["upload", "download", "getPublicUrl", "createSignedUrl", "createSignedUrls", "createSignedUploadUrl", "uploadToSignedUrl", "list", "remove", "move", "copy", "exists", "info"]);

const FROM_RE = new RegExp(`\\.from(?:<[^>\\n]{0,80}>)?\\(${WS}{0,16}(["'\`])([A-Za-z_][A-Za-z0-9_.-]{0,62})\\1(?:${WS}{1,8}as${WS}{1,8}[A-Za-z_][A-Za-z0-9_.<>\\[\\]]{0,40})?${WS}{0,16}\\)`, "g");
const NEXT_OP_RE = new RegExp(`${WS}{0,128}\\.${WS}{0,64}([A-Za-z]{3,24})\\b`, "y");
// The first argument of `.select(`, when it is a plain string or a template literal. `${...}` parts are skipped over.
const SELECT_ARG_RE = new RegExp(`\\(${WS}{0,16}(["'\`])([^"'\`\\\\]{1,800})\\1`, "y");
const SCHEMA_BEFORE_RE = new RegExp(`\\.schema\\(${WS}{0,8}["'\`]([a-z_][a-z0-9_]{0,62})["'\`]${WS}{0,8}\\)${WS}{0,64}$`);
const STORAGE_BEFORE_RE = new RegExp(`storage${WS}{0,64}$`);
const RPC_RE = new RegExp(`\\.rpc\\(${WS}{0,16}(["'\`])([A-Za-z_][A-Za-z0-9_]{0,62})\\1`, "g");
const INVOKE_RE = new RegExp(`\\.functions${WS}{0,16}\\.${WS}{0,16}invoke\\(${WS}{0,16}(["'\`])([A-Za-z0-9_-]{1,64})\\1`, "g");
const CHANGES_TABLE_RE = new RegExp(`table${WS}{0,8}:${WS}{0,8}["'\`]([A-Za-z_][A-Za-z0-9_]{0,62})["'\`]`);

const REST_RPC_RE = /\/rest\/v1\/rpc\/([A-Za-z_][A-Za-z0-9_]{0,62})(?![A-Za-z0-9_])/g;
const REST_TABLE_RE = /\/rest\/v1\/([A-Za-z_][A-Za-z0-9_]{0,62})(?![A-Za-z0-9_/])/g;
const STORAGE_PATH_RE = /\/storage\/v1\/object\/(?:public|sign|authenticated|upload\/sign|list|info)\/([A-Za-z0-9][A-Za-z0-9._-]{0,62})(?![A-Za-z0-9._-])/g;
const FUNCTIONS_PATH_RE = /\/functions\/v1\/([A-Za-z0-9_-]{1,64})(?![A-Za-z0-9_-])/g;

// Firestore, in the shapes that survive a minifier (`.collection("x")`) and the ones that do not (modular `collection(db, "x")`,
// which only a source map brings back).
const COLLECTION_CALL_RE = new RegExp(`\\.collection(?:Group)?\\(${WS}{0,16}(["'\`])([A-Za-z0-9_/-]{1,100})\\1`, "g");
const COLLECTION_FN_RE = new RegExp(`(?<![A-Za-z0-9_$.])(?:collection|collectionGroup|doc)\\(${WS}{0,16}[A-Za-z_$][A-Za-z0-9_$.]{0,40}${WS}{0,16},${WS}{0,16}(["'\`])([A-Za-z0-9_/-]{1,100})\\1`, "g");
const STORAGE_REF_RE = new RegExp(`(?<![A-Za-z0-9_$.])ref\\(${WS}{0,16}[A-Za-z_$][A-Za-z0-9_$]{0,30}${WS}{0,16},${WS}{0,16}(["'\`])([^"'\`\\\\\\n]{1,200})\\1`, "g");

function each(re: RegExp, text: string, fn: (m: RegExpExecArray) => void): void {
  re.lastIndex = 0;
  let guard = 0;
  for (let m = re.exec(text); m !== null && guard++ < MAX_HITS; m = re.exec(text)) fn(m);
}

/**
 * Names of the tables a PostgREST select string embeds: `*, order_items(*), author:profiles!author_id(name)` gives
 * order_items and profiles. Aliases, `!hint` parts and `...` spreads are removed; aggregates such as `count()` are not tables.
 */
export function embeddedTables(select: string): string[] {
  const out = new Set<string>();
  let token = "";
  for (const ch of select) {
    if (ch === "(") {
      const head = (token.trim().split("!")[0] ?? "").trim();
      const name = (head.includes(":") ? head.slice(head.lastIndexOf(":") + 1) : head).replace(/^\.\.\./, "").trim();
      if (!/(?:^|\.)(?:count|sum|avg|max|min)$/.test(name) && /^[A-Za-z_][A-Za-z0-9_]{0,62}$/.test(name) && out.size < 50) out.add(name);
      token = "";
    } else if (ch === ")" || ch === ",") token = "";
    else token += ch;
  }
  return [...out];
}

/** Every resource the text names. Duplicates are kept: callers merge them with {@link mergeResources}. */
export function enumerateResources(text: string): ResourceHit[] {
  const out: ResourceHit[] = [];
  const add = (h: ResourceHit): void => {
    if (out.length < MAX_HITS) out.push(h);
  };

  each(FROM_RE, text, (m) => {
    const name = m[2]!;
    const end = m.index + m[0].length;
    const before = text.slice(Math.max(0, m.index - 96), m.index);
    NEXT_OP_RE.lastIndex = end;
    const opMatch = NEXT_OP_RE.exec(text);
    const op = opMatch?.[1];
    const afterOp = opMatch !== null ? NEXT_OP_RE.lastIndex : -1;
    const schema = SCHEMA_BEFORE_RE.exec(before)?.[1];
    const base = { name, via: "call" as const, offset: m.index, ...(op !== undefined ? { op } : {}) };
    if (STORAGE_BEFORE_RE.test(before)) add({ ...base, kind: "bucket" });
    else if (op !== undefined && TABLE_OPS.has(op)) {
      add({ ...base, kind: "table", ...(schema !== undefined ? { schema } : {}) });
      if (op === "select" && afterOp !== -1) {
        SELECT_ARG_RE.lastIndex = afterOp;
        const arg = SELECT_ARG_RE.exec(text);
        if (arg !== null) for (const t of embeddedTables(arg[2]!)) add({ kind: "table", name: t, via: "embed", offset: m.index, ...(schema !== undefined ? { schema } : {}) });
      }
    }
    else if (op !== undefined && BUCKET_OPS.has(op)) add({ ...base, kind: "bucket" });
    // else: `.from("x")` with no operation after it. Array.from, Buffer.from and Observable.from look the same, so it is not a finding.
  });

  each(RPC_RE, text, (m) => add({ kind: "rpc", name: m[2]!, via: "call", offset: m.index }));
  each(INVOKE_RE, text, (m) => add({ kind: "edge_function", name: m[2]!, via: "call", offset: m.index }));

  let at = text.indexOf("postgres_changes");
  let seen = 0;
  while (at !== -1 && seen++ < 200) {
    const t = CHANGES_TABLE_RE.exec(text.slice(at, at + 400))?.[1];
    if (t !== undefined) add({ kind: "realtime_table", name: t, via: "call", offset: at });
    at = text.indexOf("postgres_changes", at + 16);
  }

  each(REST_RPC_RE, text, (m) => add({ kind: "rpc", name: m[1]!, via: "path", offset: m.index }));
  each(REST_TABLE_RE, text, (m) => {
    if (m[1] !== "rpc") add({ kind: "table", name: m[1]!, via: "path", offset: m.index });
  });
  each(STORAGE_PATH_RE, text, (m) => add({ kind: "bucket", name: m[1]!, via: "path", offset: m.index }));
  each(FUNCTIONS_PATH_RE, text, (m) => add({ kind: "edge_function", name: m[1]!, via: "path", offset: m.index }));

  const collection = (m: RegExpExecArray): void => {
    const first = m[2]!.split("/")[0] ?? "";
    if (first !== "") add({ kind: "firestore_collection", name: first, via: "call", offset: m.index });
  };
  each(COLLECTION_CALL_RE, text, collection);
  each(COLLECTION_FN_RE, text, collection);
  each(STORAGE_REF_RE, text, (m) => {
    // `ref(storage, "public/x.png")` and `ref(db, "users/1")` look alike; the first argument's name is the only hint, so a
    // path counts only when that argument is named like a storage handle.
    const arg = /ref\([ \t\r\n]{0,16}([A-Za-z_$][A-Za-z0-9_$]{0,30})/.exec(m[0])?.[1] ?? "";
    if (/storage/i.test(arg)) add({ kind: "firebase_storage_path", name: (m[2]!.split("/")[0] ?? "").slice(0, 100), via: "call", offset: m.index });
  });
  return out;
}

export interface MergedResource {
  kind: ResourceKind;
  name: string;
  schema?: string;
  /** How many times the code names it, across everything scanned. */
  mentions: number;
  /** Operations seen after `.from(...)`, sorted. */
  ops: string[];
  via: ("call" | "path" | "embed")[];
}

/** One entry per (kind, schema, name), with how often and how it was named. */
export function mergeResources(hits: readonly ResourceHit[]): MergedResource[] {
  const map = new Map<string, MergedResource & { opSet: Set<string>; viaSet: Set<"call" | "path" | "embed"> }>();
  for (const h of hits) {
    const key = `${h.kind}\u0000${h.schema ?? ""}\u0000${h.name}`;
    let r = map.get(key);
    if (r === undefined) {
      r = { kind: h.kind, name: h.name, ...(h.schema !== undefined ? { schema: h.schema } : {}), mentions: 0, ops: [], via: [], opSet: new Set(), viaSet: new Set() };
      map.set(key, r);
    }
    r.mentions++;
    if (h.op !== undefined) r.opSet.add(h.op);
    r.viaSet.add(h.via);
  }
  return [...map.values()]
    .map(({ opSet, viaSet, ...r }) => ({ ...r, ops: [...opSet].sort(), via: [...viaSet].sort() }))
    .sort((a, b) => (a.kind === b.kind ? a.name.localeCompare(b.name) : a.kind.localeCompare(b.kind)));
}
