// A small, linear-time HTML tag scanner. Recon reads pages from a stranger's server, so the input is hostile by default:
// no regular expression here has nested quantifiers, every attribute and tag count is capped, and every loop advances
// by at least one character. It is not an HTML parser. It finds the tags recon needs (script, link, meta, base) and the
// text of inline scripts, and skips comments.

export interface Tag {
  name: string;
  attrs: Record<string, string>;
  /** Offset of the `<` in the page. */
  start: number;
  /** Text of a `<script>` element without src, up to 1 MiB. Empty for other tags. */
  body: string;
}

const MAX_TAGS = 4000;
const MAX_ATTRS = 64;
const MAX_ATTR_VALUE = 8192;
const MAX_INLINE_SCRIPT = 1024 * 1024;

const isSpace = (c: number): boolean => c === 32 || c === 9 || c === 10 || c === 13 || c === 12;
const isNameChar = (c: number): boolean => (c >= 97 && c <= 122) || (c >= 65 && c <= 90) || (c >= 48 && c <= 57) || c === 45 || c === 58 || c === 95;

const ENTITIES: Record<string, string> = { amp: "&", quot: '"', apos: "'", lt: "<", gt: ">" };
/** Decodes the five named entities and numeric references that appear in URLs and meta content. */
export function decodeEntities(s: string): string {
  if (!s.includes("&")) return s;
  return s.replace(/&(?:#(\d{1,7})|#x([0-9a-f]{1,6})|([a-z]{2,4}));/gi, (m, dec: string | undefined, hex: string | undefined, name: string | undefined) => {
    if (name !== undefined) return ENTITIES[name.toLowerCase()] ?? m;
    const code = dec !== undefined ? Number(dec) : parseInt(hex ?? "", 16);
    return code > 0 && code < 0x110000 ? String.fromCodePoint(code) : m;
  });
}

/** Returns the wanted tags in page order. `wanted` holds lowercase names. */
export function scanTags(html: string, wanted: ReadonlySet<string>): Tag[] {
  const out: Tag[] = [];
  const n = html.length;
  // ASCII-only, so `lower` has exactly the length of `html` and every offset means the same thing in both.
  // String.prototype.toLowerCase() is not safe here: "İ" (U+0130, in Turkish text) lowercases to TWO code units, which
  // shifts every later offset by one and made the scanner find no tags at all after it.
  const lower = html.replace(/[A-Z]+/g, (m) => m.toLowerCase());
  let i = 0;
  while (i < n && out.length < MAX_TAGS) {
    const lt = html.indexOf("<", i);
    if (lt === -1) break;
    if (html.startsWith("<!--", lt)) {
      const e = html.indexOf("-->", lt + 4);
      i = e === -1 ? n : e + 3;
      continue;
    }
    let k = lt + 1;
    while (k < n && isNameChar(html.charCodeAt(k))) k++;
    if (k === lt + 1) {
      i = lt + 1;
      continue;
    }
    const name = lower.slice(lt + 1, k);
    const attrs: Record<string, string> = Object.create(null) as Record<string, string>;
    let count = 0;
    let p = k;
    while (p < n) {
      while (p < n && (isSpace(html.charCodeAt(p)) || html.charCodeAt(p) === 47)) p++;
      if (p >= n) break;
      if (html[p] === ">") {
        p++;
        break;
      }
      const s = p;
      while (p < n) {
        const c = html.charCodeAt(p);
        if (isSpace(c) || c === 61 || c === 62 || c === 47) break;
        p++;
      }
      const attr = lower.slice(s, p);
      while (p < n && isSpace(html.charCodeAt(p))) p++;
      let value = "";
      if (html[p] === "=") {
        p++;
        while (p < n && isSpace(html.charCodeAt(p))) p++;
        const q = html[p];
        if (q === '"' || q === "'") {
          const close = html.indexOf(q, p + 1);
          const stop = close === -1 ? n : close;
          value = html.slice(p + 1, stop);
          p = close === -1 ? n : close + 1;
        } else {
          const vs = p;
          while (p < n && !isSpace(html.charCodeAt(p)) && html[p] !== ">") p++;
          value = html.slice(vs, p);
        }
      }
      if (attr !== "" && count < MAX_ATTRS && !(attr in attrs)) {
        attrs[attr] = value.length > MAX_ATTR_VALUE ? value.slice(0, MAX_ATTR_VALUE) : value;
        count++;
      }
      if (p === s) p++; // no progress: skip the odd character
    }
    let body = "";
    let next = p;
    if (name === "script" || name === "style") {
      const close = lower.indexOf(`</${name}`, p);
      const stop = close === -1 ? n : close;
      if (name === "script" && attrs["src"] === undefined && wanted.has("script")) body = html.slice(p, Math.min(stop, p + MAX_INLINE_SCRIPT));
      next = stop;
    }
    if (wanted.has(name)) out.push({ name, attrs, start: lt, body });
    i = Math.max(next, lt + 1);
  }
  return out;
}

/** Resolves a reference found in a page against the page URL. Returns null for data:, javascript:, mailto: and unparseable values. */
export function resolveUrl(ref: string, base: string): string | null {
  const t = ref.trim();
  if (t === "" || t.length > 2048) return null;
  if (/^(?:data|javascript|mailto|tel|blob|about):/i.test(t)) return null;
  try {
    const u = new URL(t, base);
    if (u.protocol !== "https:" && u.protocol !== "http:") return null;
    u.hash = "";
    return u.href;
  } catch {
    return null;
  }
}
