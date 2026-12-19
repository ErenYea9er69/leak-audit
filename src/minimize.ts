import type { Redactor, Tally } from "./redact.js";

// A response can hold thousands of people. What the report needs is how many rows came back and what one of them looks
// like with the personal data masked. Everything else is thrown away here, before anything reaches a file.

export interface Collection {
  path: string;
  rows: number;
}

export type MinimizedBody =
  | { kind: "empty" }
  | { kind: "text"; chars: number; excerpt: string; excerptTruncated: boolean }
  | {
      kind: "json";
      shape: "array" | "object" | "scalar";
      /** Length of the row set: the root array, or the longest array inside a root object. null when the body is not a row set. */
      rows: number | null;
      /** Every array found in a root object, by path, so a second table in the same response is still counted. */
      collections: Collection[];
      /** One row, masked and cut down. null when there is no row. */
      sample: unknown;
      sampleCutShort: boolean;
    };

const EXCERPT_CHARS = 256;
const MAX_COLLECTIONS = 20;
const FIND_DEPTH = 6;
const SAMPLE_STRING = 200;
const SAMPLE_KEYS = 30;
const SAMPLE_DEPTH = 6;
const SAMPLE_NODES = 200;

type Plain = Record<string, unknown>;

function isObject(v: unknown): v is Plain {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function findCollections(root: Plain, r: Redactor, tally: Tally): { path: string; items: unknown[] }[] {
  const found: { path: string; items: unknown[] }[] = [];
  const visit = (o: Plain, path: string, depth: number): void => {
    for (const [key, value] of Object.entries(o)) {
      if (found.length >= MAX_COLLECTIONS) return;
      const here = `${path}.${r.text(key, tally)}`;
      if (Array.isArray(value)) found.push({ path: here, items: value });
      else if (isObject(value) && depth < FIND_DEPTH) visit(value, here, depth + 1);
    }
  };
  visit(root, "$", 0);
  return found;
}

/** Cuts a value that is already masked down to a size that fits in a report. Never called on unmasked data. */
function shrink(v: unknown, state: { nodes: number; cut: boolean }, depth: number): unknown {
  if (++state.nodes > SAMPLE_NODES || depth > SAMPLE_DEPTH) {
    state.cut = true;
    return "…[cut]";
  }
  if (typeof v === "string") {
    if (v.length <= SAMPLE_STRING) return v;
    state.cut = true;
    return `${v.slice(0, SAMPLE_STRING)}…[+${v.length - SAMPLE_STRING} chars]`;
  }
  if (Array.isArray(v)) {
    if (v.length === 0) return [];
    if (v.length > 1) state.cut = true;
    const first = shrink(v[0], state, depth + 1);
    return v.length > 1 ? [first, `…[+${v.length - 1} more]`] : [first];
  }
  if (isObject(v)) {
    const out: Plain = Object.create(null) as Plain;
    const entries = Object.entries(v);
    for (const [k, val] of entries.slice(0, SAMPLE_KEYS)) out[k] = shrink(val, state, depth + 1);
    if (entries.length > SAMPLE_KEYS) {
      state.cut = true;
      out["…"] = `[+${entries.length - SAMPLE_KEYS} keys]`;
    }
    return out;
  }
  return v;
}

export function minimizeBody(body: string, contentType: string | undefined, r: Redactor, tally: Tally): MinimizedBody {
  if (body === "") return { kind: "empty" };

  let parsed: unknown;
  let isJson = false;
  if ((contentType !== undefined && /json/i.test(contentType)) || /^\s*[[{]/.test(body)) {
    try {
      parsed = JSON.parse(body);
      isJson = true;
    } catch {
      /* not JSON after all; stored as text below */
    }
  }

  if (!isJson) {
    // Redact the whole body, then cut. Cutting first could leave half a token that no pattern recognises.
    const masked = r.text(body, tally);
    const excerpt = masked.slice(0, EXCERPT_CHARS);
    return { kind: "text", chars: body.length, excerpt, excerptTruncated: masked.length > EXCERPT_CHARS };
  }

  let shape: "array" | "object" | "scalar";
  let rows: number | null;
  let collections: Collection[] = [];
  let picked: unknown;
  if (Array.isArray(parsed)) {
    shape = "array";
    rows = parsed.length;
    picked = parsed[0];
  } else if (isObject(parsed)) {
    shape = "object";
    const found = findCollections(parsed, r, tally);
    collections = found.map((c) => ({ path: c.path, rows: c.items.length }));
    if (found.length === 0) {
      rows = null;
      picked = parsed; // not a row set: the object itself is the one thing worth showing
    } else {
      const largest = found.reduce((a, b) => (b.items.length > a.items.length ? b : a));
      rows = largest.items.length;
      picked = largest.items[0];
    }
  } else {
    shape = "scalar";
    rows = null;
    picked = parsed;
  }

  if (rows === 0 || picked === undefined) {
    return { kind: "json", shape, rows, collections, sample: null, sampleCutShort: false };
  }
  // Mask first, then shorten. The unmasked row never leaves this function.
  const state = { nodes: 0, cut: false };
  const sample = shrink(r.json(picked, tally), state, 0);
  return { kind: "json", shape, rows, collections, sample, sampleCutShort: state.cut };
}
