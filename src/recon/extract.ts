import { classifyKey, type KeyInfo } from "./keys.js";

// Bundle config extractor: what a public JavaScript file (or the page around it) says about the backend it talks to.
// Pure functions over text. Nothing here sends traffic or touches disk. Values found here stay in memory; what reaches
// the inventory is chosen and masked by inventory.ts, and a secret-class key is never kept at all (see keys.ts).
//
// Every scan is linear in the input: token scanners use indexOf and one forward pass per hit (and skip past what they
// read), regular expressions have bounded quantifiers and no nesting. Bundles are up to 5 MiB and hostile.

const MAX_HITS = 2000;
const MAX_TOKEN = 16_384;

const isB64 = (c: number): boolean => (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 95 || c === 45;
const isAlnum = (c: number): boolean => (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122);

/** Occurrences of `prefix` followed by a run of characters accepted by `cls`, as whole tokens. */
function prefixedRuns(text: string, prefix: string, cls: (c: number) => boolean, minTail: number, maxTail: number, edge: (c: number) => boolean = isAlnum): { value: string; offset: number }[] {
  const out: { value: string; offset: number }[] = [];
  let i = text.indexOf(prefix);
  while (i !== -1 && out.length < MAX_HITS) {
    const before = i === 0 ? 0 : text.charCodeAt(i - 1);
    let j = i + prefix.length;
    const limit = Math.min(text.length, j + maxTail + 1);
    while (j < limit && cls(text.charCodeAt(j))) j++;
    const tail = j - (i + prefix.length);
    if ((i === 0 || !edge(before)) && tail >= minTail && tail <= maxTail) out.push({ value: text.slice(i, j), offset: i });
    i = text.indexOf(prefix, Math.max(j, i + 1));
  }
  return out;
}

export interface KeyHit {
  /** The raw value. Callers must not store it unless info.class is "publishable". */
  value: string;
  offset: number;
  info: KeyInfo;
}

export interface SupabaseUrlHit {
  url: string;
  ref: string;
  offset: number;
}

export interface FirebaseHit {
  offset: number;
  apiKey?: string;
  authDomain?: string;
  projectId?: string;
  storageBucket?: string;
  databaseURL?: string;
  messagingSenderId?: string;
  appId?: string;
  measurementId?: string;
}

export type ThirdPartyProvider = "stripe" | "google" | "sentry" | "google_analytics" | "google_tag_manager" | "adsense" | "posthog";

export interface ThirdPartyHit {
  provider: ThirdPartyProvider;
  /** What it is, in words. */
  kind: string;
  /** The value. For identifiers such as a Google Analytics id it is shown in the report; for keys it never is. */
  value: string;
  /** true: an identifier that is public on every page load. false: a key whose exposure is a design choice of the provider. */
  identifier: boolean;
  offset: number;
}

export interface UrlHit {
  url: string;
  offset: number;
}

export interface Extracted {
  supabaseUrls: SupabaseUrlHit[];
  /** Supabase-style keys (publishable, secret, user token) and the JWTs that are not Supabase's, classified. */
  keys: KeyHit[];
  /** JWT-shaped strings that are not Supabase API keys (another provider's token, or something else). Counted, never kept. */
  otherJwts: number;
  firebase: FirebaseHit[];
  thirdParty: ThirdPartyHit[];
  urls: UrlHit[];
  /** Short names of things the text proves about the stack, for the fingerprint. */
  markers: Set<string>;
}

// --- Supabase ---------------------------------------------------------------------------------------------------

const SUPABASE_URL_RE = /(?:https|wss):\/\/([a-z]{20})\.supabase\.co(?![a-z0-9.-])/g;

function supabaseUrls(text: string): SupabaseUrlHit[] {
  const out: SupabaseUrlHit[] = [];
  SUPABASE_URL_RE.lastIndex = 0;
  for (let m = SUPABASE_URL_RE.exec(text); m !== null && out.length < MAX_HITS; m = SUPABASE_URL_RE.exec(text)) {
    out.push({ url: `https://${m[1]!}.supabase.co`, ref: m[1]!, offset: m.index });
  }
  return out;
}

const isJwtChar = (c: number): boolean => isB64(c) || c === 46;

function jwtCandidates(text: string): { value: string; offset: number }[] {
  const out: { value: string; offset: number }[] = [];
  let i = text.indexOf("eyJ");
  while (i !== -1 && out.length < MAX_HITS) {
    let j = i;
    const limit = Math.min(text.length, i + MAX_TOKEN + 1);
    while (j < limit && isJwtChar(text.charCodeAt(j))) j++;
    const insideRun = i > 0 && isJwtChar(text.charCodeAt(i - 1));
    if (!insideRun && j - i <= MAX_TOKEN) {
      const run = text.slice(i, j);
      const dots = run.split(".").length - 1;
      if (dots === 2) out.push({ value: run, offset: i });
    }
    i = text.indexOf("eyJ", Math.max(j, i + 1));
  }
  return out;
}

function keys(text: string, nowMs: number): { hits: KeyHit[]; otherJwts: number } {
  const hits: KeyHit[] = [];
  let otherJwts = 0;
  for (const c of jwtCandidates(text)) {
    const info = classifyKey(c.value, nowMs);
    if (info === null) continue; // eyJ... with two dots that does not decode is not a token
    if (info.class === "unknown") otherJwts++;
    else hits.push({ value: c.value, offset: c.offset, info });
  }
  for (const prefix of ["sb_publishable_", "sb_secret_"] as const) {
    for (const r of prefixedRuns(text, prefix, isB64, 16, 128)) {
      const info = classifyKey(r.value, nowMs);
      if (info !== null) hits.push({ value: r.value, offset: r.offset, info });
    }
  }
  return { hits, otherJwts };
}

// --- Firebase ---------------------------------------------------------------------------------------------------

const FIREBASE_FIELDS = ["apiKey", "authDomain", "projectId", "storageBucket", "databaseURL", "messagingSenderId", "appId", "measurementId"] as const;
type FirebaseField = (typeof FIREBASE_FIELDS)[number];
const FIREBASE_WINDOW = 1500;

// `apiKey: "..."` as written in source, and `apiKey:"..."` or `"apiKey":"..."` as a minifier or JSON leaves it.
const fieldRe = (name: FirebaseField): RegExp => new RegExp(`["']?\\b${name}["']?[ \\t\\r\\n]{0,8}:[ \\t\\r\\n]{0,8}["'\`]([^"'\`\\\\\\n]{1,200})["'\`]`, "g");

function firebaseConfigs(text: string): FirebaseHit[] {
  const found = new Map<FirebaseField, { value: string; offset: number }[]>();
  for (const f of FIREBASE_FIELDS) {
    const re = fieldRe(f);
    const list: { value: string; offset: number }[] = [];
    for (let m = re.exec(text); m !== null && list.length < 200; m = re.exec(text)) list.push({ value: m[1]!, offset: m.index });
    found.set(f, list);
  }
  const looksFirebase = (f: FirebaseField, v: string): boolean => {
    switch (f) {
      case "apiKey": return /^AIza[0-9A-Za-z_-]{35}$/.test(v);
      case "authDomain": return /^[a-z0-9-]{1,63}\.(?:firebaseapp\.com|web\.app)$/i.test(v) || /^[a-z0-9.-]{3,100}$/i.test(v);
      case "projectId": return /^[a-z][a-z0-9-]{4,28}[a-z0-9]$/.test(v);
      case "storageBucket": return /^[a-z0-9._-]{3,100}(?:\.appspot\.com|\.firebasestorage\.app)$/.test(v);
      case "databaseURL": return /^https:\/\/[a-z0-9-]{1,63}(?:-default-rtdb)?\.(?:[a-z0-9-]+\.)?(?:firebaseio\.com|firebasedatabase\.app)\/?$/.test(v);
      case "messagingSenderId": return /^\d{8,16}$/.test(v);
      case "appId": return /^1:\d{8,16}:(?:web|android|ios):[0-9a-f]{8,40}$/.test(v);
      case "measurementId": return /^G-[A-Z0-9]{6,14}$/.test(v);
    }
  };
  // A config is anchored on its apiKey (the AIza string) or, failing that, its projectId, and takes the nearest
  // matching value of each other field within a window. Fields that do not look like Firebase's are ignored.
  const anchors = [...(found.get("apiKey") ?? []).filter((a) => looksFirebase("apiKey", a.value)), ...(found.get("projectId") ?? []).filter((a) => looksFirebase("projectId", a.value))];
  const out: FirebaseHit[] = [];
  for (const a of anchors) {
    const hit: FirebaseHit = { offset: a.offset };
    for (const f of FIREBASE_FIELDS) {
      const near = (found.get(f) ?? [])
        .filter((c) => Math.abs(c.offset - a.offset) <= FIREBASE_WINDOW && looksFirebase(f, c.value))
        .sort((x, y) => Math.abs(x.offset - a.offset) - Math.abs(y.offset - a.offset))[0];
      if (near !== undefined) hit[f] = near.value;
    }
    const hasProject = hit.projectId !== undefined;
    const duplicate = out.some((o) => (hasProject && o.projectId === hit.projectId) || (o.apiKey !== undefined && o.apiKey === hit.apiKey));
    // A projectId alone is not enough to call it a config: it must come with a second Firebase field.
    const fields = Object.keys(hit).length - 1;
    if (!duplicate && fields >= 2) out.push(hit);
  }
  return out;
}

// --- Third-party keys and identifiers ---------------------------------------------------------------------------

const SENTRY_DSN_RE = /https:\/\/[0-9a-f]{32}@[A-Za-z0-9.-]{1,80}\/\d{1,12}/g;
const GA4_RE = /(?<![A-Za-z0-9])G-[A-Z0-9]{8,12}(?![A-Za-z0-9])/g;
const GTM_RE = /(?<![A-Za-z0-9])GTM-[A-Z0-9]{4,8}(?![A-Za-z0-9])/g;
const ADSENSE_RE = /(?<![A-Za-z0-9-])ca-pub-\d{16}(?!\d)/g;

function thirdParty(text: string): ThirdPartyHit[] {
  const out: ThirdPartyHit[] = [];
  const add = (provider: ThirdPartyProvider, kind: string, value: string, identifier: boolean, offset: number): void => {
    if (out.length < MAX_HITS) out.push({ provider, kind, value, identifier, offset });
  };
  for (const p of ["pk_live_", "pk_test_"] as const) {
    for (const r of prefixedRuns(text, p, isAlnum, 20, 120)) add("stripe", p === "pk_live_" ? "stripe publishable key (live)" : "stripe publishable key (test)", r.value, false, r.offset);
  }
  for (const r of prefixedRuns(text, "AIza", isB64, 35, 35)) add("google", "google api key", r.value, false, r.offset);
  for (const r of prefixedRuns(text, "phc_", isAlnum, 30, 80)) add("posthog", "posthog project key", r.value, false, r.offset);
  for (const [re, provider, kind] of [
    [SENTRY_DSN_RE, "sentry", "sentry dsn"],
    [GA4_RE, "google_analytics", "google analytics 4 measurement id"],
    [GTM_RE, "google_tag_manager", "google tag manager container id"],
    [ADSENSE_RE, "adsense", "adsense publisher id"],
  ] as const) {
    re.lastIndex = 0;
    for (let m = re.exec(text); m !== null && out.length < MAX_HITS; m = re.exec(text)) add(provider, kind, m[0], provider !== "sentry", m.index);
  }
  return out;
}

// --- Absolute URLs ----------------------------------------------------------------------------------------------

// Host up to 253 characters, optional port, optional path of at most 200 characters. The path class stops at quotes,
// backticks, whitespace, brackets, braces and angle brackets, so a URL inside a string literal ends with the string.
const URL_RE = /https?:\/\/[A-Za-z0-9][A-Za-z0-9.-]{0,252}(?::\d{1,5})?(?:\/[A-Za-z0-9._~!$&*+,;=:@%/-]{0,200})?/g;

function absoluteUrls(text: string): UrlHit[] {
  const out: UrlHit[] = [];
  URL_RE.lastIndex = 0;
  for (let m = URL_RE.exec(text); m !== null && out.length < 5000; m = URL_RE.exec(text)) out.push({ url: m[0].replace(/[.,;:]+$/, ""), offset: m.index });
  return out;
}

// --- Markers ----------------------------------------------------------------------------------------------------

// Strings that code only contains when it is built on the named thing. Library code keeps these, minified or not.
const MARKERS: readonly [string, string][] = [
  ["react", "react.transitional.element"], // React 19
  ["react", 'Symbol.for("react.element")'], // React 18 and earlier, as shipped
  ["react", "__reactFiber$"],
  ["vite", "__vitePreload"],
  ["vite", "__vite__mapDeps"],
  ["vite", "vite/preload-helper"],
  ["vite-dev", "/@vite/client"],
  ["next", "__NEXT_DATA__"],
  ["next", "__next_f"],
  ["next", "/_next/static/"],
  ["webpack", "webpackChunk"],
  ["webpack", "webpackJsonp"],
  ["supabase-js", "supabase-js-"],
  ["supabase-rest", "/rest/v1/"],
  ["supabase-auth", "/auth/v1/"],
  ["supabase-storage", "/storage/v1/"],
  ["supabase-functions", "/functions/v1/"],
  ["firebase-sdk", "fire-core"],
  ["firebase-sdk", "firestore.googleapis.com"],
  ["firebase-sdk", "firebaseio.com"],
  ["firebase-sdk", "identitytoolkit.googleapis.com"],
  ["graphql", "__typename"],
  ["graphql", "/graphql"],
  ["lovable", "gptengineer"],
  ["lovable", "lovable.app"],
  ["lovable", "lovableproject.com"],
  ["lovable", "lovable.dev"],
];

function markers(text: string): Set<string> {
  const out = new Set<string>();
  for (const [name, needle] of MARKERS) if (!out.has(name) && text.includes(needle)) out.add(name);
  return out;
}

/** Everything the extractor knows how to find in one text. `nowMs` only decides whether a JWT's exp has passed. */
export function extractConfig(text: string, nowMs: number): Extracted {
  const k = keys(text, nowMs);
  return {
    supabaseUrls: supabaseUrls(text),
    keys: k.hits,
    otherJwts: k.otherJwts,
    firebase: firebaseConfigs(text),
    thirdParty: thirdParty(text),
    urls: absoluteUrls(text),
    markers: markers(text),
  };
}

export const EMPTY_EXTRACTED = (): Extracted => ({ supabaseUrls: [], keys: [], otherJwts: 0, firebase: [], thirdParty: [], urls: [], markers: new Set() });
