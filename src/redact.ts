import { RedactionError, UsageError } from "./errors.js";

// Runs before anything is written to disk. It never writes, never reads a file and never touches the network.
// Two layers: patterns that recognise a value by its shape (email, JWT, UUID...), and rules that recognise it by the
// name it sits under (`password`, `user_id`, `apikey=`). Free-text names cannot be recognised by shape; see README.

export const KINDS = ["email", "phone", "jwt", "token", "secret", "id", "name", "card", "iban", "ip", "pii"] as const;
export type Kind = (typeof KINDS)[number];
export type Tally = Partial<Record<Kind, number>>;

export const MASKS: Readonly<Record<Kind, string>> = {
  email: "[email]",
  phone: "[phone]",
  jwt: "[jwt]",
  token: "[token]",
  secret: "[secret]",
  id: "[id]",
  name: "[name]",
  card: "[card]",
  iban: "[iban]",
  ip: "[ip]",
  pii: "[pii]",
};
// Built from KINDS so a new kind cannot be forgotten here, which would make a second pass mask a mask.
const TAGS = KINDS.join("|");
const MASK_TAG = new RegExp(`^\\[(?:${TAGS})\\]$`);
const TAG_AT = new RegExp(`^\\[(?:${TAGS})\\]`);

const MAX_DEPTH = 40;
const MAX_NODES = 200_000;
const MAX_TEXT_CHARS = 8 * 1024 * 1024;
const MAX_NESTED_JSON_CHARS = 256 * 1024;
const MAX_HEADER_VALUE_CHARS = 512;
const MAX_DROPPED_HEADERS = 50;

function bump(t: Tally | undefined, k: Kind, n = 1): void {
  if (t !== undefined) t[k] = (t[k] ?? 0) + n;
}

// ---------------------------------------------------------------------------------------------------------------
// Shape patterns. Each regex is linear: a lookbehind pins the start to the beginning of a run, and every quantifier
// is either bounded or runs over one character class. Order matters and is the order of this array.
// ---------------------------------------------------------------------------------------------------------------

interface Rule {
  name: string;
  kind: Kind;
  re: RegExp;
  /** Replacement text, or null to leave this match alone. Defaults to the mask for `kind`. */
  mask?: (match: string) => string | null;
}

const hasDigit = (s: string): boolean => /\d/.test(s);
const hasLetter = (s: string): boolean => /[A-Za-z]/.test(s);

/** Luhn checksum over the digits of `s`. A random 16-digit number passes one time in ten, a real card always does. */
function luhn(s: string): boolean {
  const digits = s.replace(/\D/g, "");
  let sum = 0;
  for (let i = 0; i < digits.length; i++) {
    let d = digits.charCodeAt(digits.length - 1 - i) - 48;
    if (i % 2 === 1) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
  }
  return sum % 10 === 0;
}

/** 13-19 digits, first digit 2-6 (Visa, Mastercard, Amex, Discover, UnionPay, Mir...), Luhn. Epoch milliseconds and snowflake ids start with 1. */
function isCardNumber(s: string): boolean {
  const digits = s.replace(/\D/g, "");
  return digits.length >= 13 && digits.length <= 19 && /^[2-6]/.test(digits) && luhn(digits);
}

/** A whole number of seven digits or more (a price in cents or a row count is rarely that long; an identifier is). */
function isLongInteger(n: number): boolean {
  return Number.isInteger(n) && Math.abs(n) >= 1_000_000;
}

/** ISO 13616 mod-97 check. Keeps `AB12 CDEF GHIJ KLMN` and similar from being taken for an account number. */
function isIban(s: string): boolean {
  const t = s.replace(/ /g, "").toUpperCase();
  if (t.length < 15 || t.length > 34 || !/^[A-Z]{2}\d{2}[A-Z0-9]+$/.test(t)) return false;
  let rem = 0;
  for (const ch of t.slice(4) + t.slice(0, 4)) {
    const v = ch >= "A" ? ch.charCodeAt(0) - 55 : ch.charCodeAt(0) - 48; // A=10 ... Z=35
    rem = (rem * (v > 9 ? 100 : 10) + v) % 97;
  }
  return rem === 1;
}

/** Structure check for an IPv6 address found by a loose pattern. Times (12:30:45), MACs and `std::string` fail it. */
function isIpv6(s: string): boolean {
  if (!/^[0-9a-f:]+$/i.test(s) || s.includes(":::")) return false;
  if ((s.match(/[0-9a-f]/gi) ?? []).length < 3) return false;
  const halves = s.split("::");
  if (halves.length > 2) return false;
  const groups = (h: string): string[] => (h === "" ? [] : h.split(":"));
  const ok = (g: string[]): boolean => g.every((x) => /^[0-9a-f]{1,4}$/i.test(x));
  if (halves.length === 1) {
    const g = groups(s);
    return g.length === 8 && ok(g);
  }
  const left = groups(halves[0] ?? "");
  const right = groups(halves[1] ?? "");
  return left.length + right.length <= 7 && ok(left) && ok(right);
}

export const TEXT_RULES: readonly Rule[] = [
  {
    name: "jwt",
    kind: "jwt",
    re: /(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{5,}\.eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*/g,
  },
  {
    name: "bearer",
    kind: "token",
    // 20+ characters so the words "Bearer authentication" are left alone.
    re: /(?<![A-Za-z0-9])Bearer[ \t]+[A-Za-z0-9._~+/=-]{20,}/gi,
    mask: () => "Bearer [token]",
  },
  {
    name: "vendor_token",
    kind: "token",
    // Prefixes of keys that are secret or that look like secrets in a report. sb_* is the Supabase format from
    // supabase.com/docs/guides/api/api-keys; its length is not documented, so the tail length here is permissive.
    re: new RegExp(
      "(?<![A-Za-z0-9])(?:" +
        "sb_(?:secret|publishable)_[A-Za-z0-9_-]{8,}" +
        "|(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{16,}" +
        "|whsec_[A-Za-z0-9]{16,}" +
        "|gh[pousr]_[A-Za-z0-9]{30,}" +
        "|github_pat_[A-Za-z0-9_]{30,}" +
        "|xox[abprs]-[A-Za-z0-9-]{10,}" +
        "|A(?:KIA|SIA)[0-9A-Z]{16,}" +
        "|AIza[0-9A-Za-z_-]{35,}" +
        "|sk-ant-[A-Za-z0-9_-]{20,}" +
        "|npm_[A-Za-z0-9]{36,}" +
        ")",
      "g",
    ),
  },
  // "assignment" (secret-named key=value) runs between here and the next rule; see maskAssignments().
  {
    name: "email",
    kind: "email",
    // %40 is an @ that went through a URL. Unicode letters are allowed: j\u00f3zef@example.pl is an email too.
    re: /(?<![\p{L}\p{N}._%+-])[\p{L}\p{N}._%+-]{1,128}(?:@|%40)[\p{L}\p{N}-]{1,63}(?:\.[\p{L}\p{N}-]{1,63})*\.\p{L}{2,24}(?![\p{L}\p{N}-])/gu,
  },
  {
    name: "uuid",
    kind: "id",
    re: /(?<![0-9A-Za-z])[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}(?![0-9A-Za-z])/g,
  },
  {
    name: "prefixed_id",
    kind: "id",
    // Stripe-style ids (cus_NffrFeUfNV2Hib). The tail must look random, so `prod_configuration` is left alone.
    re: /(?<![A-Za-z0-9])(?:cus|acct|sub|pi|ch|in|evt|pm|price|prod|cs|seti|si|txn)_[A-Za-z0-9]{14,}/g,
    mask: (m) => {
      const tail = m.slice(m.indexOf("_") + 1);
      return hasDigit(tail) || (/[A-Z]/.test(tail) && /[a-z]/.test(tail)) ? MASKS.id : null;
    },
  },
  {
    name: "phone",
    kind: "phone",
    // +<country> <digits with separators>, 7 to 15 digits. A leading 0 after + is not a country code, so +01:00 stays.
    re: /(?<![A-Za-z0-9+])\+[1-9][\d ().\u00a0-]{5,18}\d/g,
    mask: (m) => {
      const digits = m.replace(/\D/g, "").length;
      return digits >= 7 && digits <= 15 ? MASKS.phone : null;
    },
  },
  {
    name: "phone_nanp",
    kind: "phone",
    // (415) 555-2671, 415-555-2671, 415.555.2671. Dates (2026-12-19) and IPv4 addresses have other shapes.
    re: /(?<![\d.-])\(?\d{3}\)?[ .-]\d{3}[ .-]\d{4}(?![\d-])/g,
  },
  {
    name: "iban",
    kind: "iban",
    // DE89 3704 0044 0532 0130 00, or the same without spaces. The mod-97 check decides; the pattern only finds candidates.
    re: /(?<![A-Za-z0-9])[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?(?![A-Za-z0-9])/gi,
    mask: (m) => (isIban(m) ? MASKS.iban : null),
  },
  {
    name: "card",
    kind: "card",
    // 4111 1111 1111 1111, 4111-1111-1111-1111, Amex 3782 822463 10005, or one unbroken run of 13-19 digits.
    // Whole runs only, so "4111111111111111" inside a longer number is not cut out of it. Luhn decides.
    re: /(?<!\d)(?:\d{4}([ -])\d{4}\1\d{4}\1\d{4}|\d{4}([ -])\d{6}\2\d{4,5}|\d{13,19})(?!\d)/g,
    mask: (m) => (isCardNumber(m) ? MASKS.card : null),
  },
  {
    name: "ssn",
    kind: "pii",
    // US social security number, 123-45-6789, without the area numbers that are never issued.
    re: /(?<![\d-])(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}(?![\d-])/g,
  },
  {
    name: "ipv4",
    kind: "ip",
    // Four octets of 0-255. A fifth group (1.2.3.4.5, a version string) or a longer first group is not an address.
    re: /(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?!\d|\.\d)/g,
  },
  {
    name: "ipv6",
    kind: "ip",
    // A run of hex digits and colons is only a candidate; isIpv6() decides. Starts are pinned by the lookbehind, so a
    // long hex run costs one attempt, not one per character.
    re: /(?<![0-9A-Fa-f:.])[0-9A-Fa-f:]{3,45}(?![0-9A-Fa-f:.])/g,
    mask: (m) => (isIpv6(m) ? MASKS.ip : null),
  },
  {
    name: "generic_token",
    kind: "token",
    // A long run of letters and digits with few separators: session ids, hex secrets, random API keys.
    // Slugs (many hyphens) and pure-letter or pure-digit runs are left alone.
    re: /(?<![A-Za-z0-9_-])[A-Za-z0-9_-]{32,}/g,
    mask: (m) => {
      const seps = m.length - m.replace(/[_-]/g, "").length;
      return hasDigit(m) && hasLetter(m) && seps * 8 <= m.length ? MASKS.token : null;
    },
  },
];

/** Every pattern and key rule by name. A test requires each name to have a positive case and a near-miss. */
export const PATTERN_NAMES: readonly string[] = [
  ...TEXT_RULES.map((r) => r.name),
  "assignment",
  "embedded_url",
  "url_query",
  "url_path_number",
  "key_secret",
  "key_email",
  "key_phone",
  "key_card",
  "key_iban",
  "key_ip",
  "key_pii",
  "key_id",
  "key_name",
  "extra_term",
];

// ---------------------------------------------------------------------------------------------------------------
// Name rules: what a field is called decides how its value is masked.
// ---------------------------------------------------------------------------------------------------------------

const norm = (k: string): string => k.toLowerCase().replace(/[\s._-]/g, "");

const JSON_SECRET = new Set([
  "apikey", "accesskey", "secretkey", "privatekey", "servicekey", "servicerolekey", "anonkey", "authkey",
  "token", "accesstoken", "refreshtoken", "idtoken", "authtoken", "sessiontoken", "csrftoken", "xsrftoken",
  "secret", "clientsecret", "password", "passwd", "pwd", "passphrase", "newpassword", "oldpassword", "currentpassword",
  "authorization", "jwt", "signature", "cookie", "setcookie", "credential", "credentials", "otp",
  "xamzsignature", "xamzcredential", "xamzsecuritytoken", // pre-signed S3 and Supabase Storage URLs
]);
// In a URL query, short names such as `key`, `sig` and `code` are secrets too. In a response body they are not:
// `code` carries the PostgREST error code that Section 4 needs to tell a permission error from an empty table.
const QUERY_SECRET = new Set([
  ...JSON_SECRET,
  "key", "auth", "bearer", "sig", "session", "sessionid", "sid", "code", "pin",
]);
// csrf_token, x-auth-token, sb-abc-auth-token, new_password, stripe_apikey. The name must END in the word, so
// token_count, tokens, passwordless and secretary are not secrets.
const SECRET_SUFFIX = /(?:token|secret|password|passwd|apikey)$/;
const EMAIL_KEYS = new Set(["email", "emailaddress", "mail", "useremail", "owneremail", "contactemail"]);
const PHONE_KEYS = new Set([
  "phone", "phonenumber", "mobile", "mobilenumber", "tel", "telephone", "cell", "cellphone", "msisdn", "whatsapp", "fax", "contactphone",
]);
const NAME_KEYS = new Set([
  "name", "fullname", "firstname", "lastname", "middlename", "givenname", "familyname", "surname", "displayname",
  "username", "nickname", "realname", "legalname", "preferredname", "customername", "ownername", "contactname",
  "authorname", "membername", "fname", "lname", "handle", "screenname",
]);
// Payment and bank details, network addresses, and personal data that no shape recognises. This is a list of names, so it
// is only as good as the column names it knows; see "Known limits of Phase 2" in the README.
const CARD_KEYS = new Set([
  "cardnumber", "cardno", "cardnum", "creditcard", "creditcardnumber", "ccnumber", "ccnum", "cc", "pan", "cvv", "cvv2", "cvc", "cvc2", "securitycode",
]);
const IBAN_KEYS = new Set([
  "iban", "bankaccount", "bankaccountnumber", "accountnumber", "accountno", "routingnumber", "sortcode", "bban",
]);
const IP_KEYS = new Set([
  "ip", "ipaddress", "ipaddr", "ipv4", "ipv6", "clientip", "remoteip", "userip", "lastip", "signupip", "loginip", "lastloginip", "remoteaddr", "xforwardedfor",
]);
const PII_KEYS = new Set([
  // identity documents and tax numbers
  "ssn", "socialsecuritynumber", "sin", "nino", "nationalinsurancenumber", "nationalid", "nationalidnumber", "nid", "cin", "idnumber", "idcard", "idcardnumber",
  "passport", "passportnumber", "passportno", "taxid", "taxnumber", "tin", "drivinglicense", "drivinglicence", "driverlicense", "licensenumber", "licencenumber",
  "medicalrecordnumber", "mrn", "insurancenumber", "healthid",
  // where and when a person was born or lives
  "dob", "birthdate", "dateofbirth", "birthday", "address", "address1", "address2", "addressline1", "addressline2", "streetaddress", "street", "streetname",
  "housenumber", "zip", "zipcode", "postcode", "postalcode", "latitude", "longitude", "lat", "lng", "lon", "coordinates", "geo", "geolocation", "gps",
  // health, and special categories
  "diagnosis", "symptoms", "medication", "medications", "allergies", "prescription", "treatment", "medicalhistory", "healthcondition", "medicalcondition",
  "ethnicity", "race", "religion", "sexualorientation", "disability", "politicalopinion",
  // free text a person wrote about themselves or about someone else, and personal income
  "bio", "biography", "about", "aboutme", "notes", "note", "comment", "comments", "remarks", "salary", "income", "wage",
]);
const ID_FLAT = new Set([
  "id", "ids", "uid", "uuid", "guid", "userid", "ownerid", "tenantid", "orgid", "accountid", "customerid", "deviceid", "profileid", "memberid",
]);

function isIdKey(raw: string): boolean {
  if (ID_FLAT.has(norm(raw))) return true;
  // user_id, user-id, user.id, userId, userID. Not `valid`, `paid` or `android`.
  return /[_.-](?:id|ids|uid|uuid|guid)$/i.test(raw) || /[a-z0-9](?:Id|Ids|ID|IDs|Uuid|UUID|Uid|UID|Guid|GUID)$/.test(raw);
}

export function keyKind(raw: string, where: "json" | "query"): Kind | null {
  const n = norm(raw);
  if ((where === "json" ? JSON_SECRET : QUERY_SECRET).has(n) || SECRET_SUFFIX.test(n)) return "secret";
  if (EMAIL_KEYS.has(n)) return "email";
  if (PHONE_KEYS.has(n)) return "phone";
  if (CARD_KEYS.has(n)) return "card";
  if (IBAN_KEYS.has(n)) return "iban";
  if (IP_KEYS.has(n)) return "ip";
  if (PII_KEYS.has(n)) return "pii";
  if (isIdKey(raw)) return "id";
  if (NAME_KEYS.has(n)) return "name";
  return null;
}

// ---------------------------------------------------------------------------------------------------------------
// Secret-named key=value pairs inside free text: `apikey=abc`, `"password":"hunter 2"`, `access_token: abc`.
// Scanned by hand so a quoted value with spaces, or an unterminated quote, is handled in one forward pass.
// ---------------------------------------------------------------------------------------------------------------

function maskAssignments(s: string, tally: Tally | undefined): string {
  const head = /(?<![A-Za-z0-9_.-])([A-Za-z][A-Za-z0-9_.-]{0,40})(["']?)([ \t]*[:=][ \t]*)/g;
  let out = "";
  let last = 0;
  for (let m = head.exec(s); m !== null; m = head.exec(s)) {
    const name = m[1] ?? "";
    const dotted = name.split(".").pop() ?? "";
    const normalized = norm(dotted);
    if (!JSON_SECRET.has(normalized) && !SECRET_SUFFIX.test(normalized)) {
      head.lastIndex = m.index + name.length;
      continue;
    }
    const start = m.index + m[0].length;
    const quote = s[start];
    let end = start;
    // Already masked by an earlier pass (a mask tag, or "Bearer [token]"): leave it, so a second pass changes nothing.
    const done = TAG_AT.exec(s.slice(start, start + 16)) ?? /^Bearer \[token\]/.exec(s.slice(start, start + 16));
    if (done !== null) {
      head.lastIndex = start + done[0].length;
      continue;
    }
    if (quote === '"' || quote === "'") {
      let j = start + 1;
      while (j < s.length && s[j] !== quote) j += s[j] === "\\" ? 2 : 1;
      end = Math.min(j + 1, s.length); // unterminated: mask to the end rather than guess where it stops
    } else {
      while (end < s.length && !/[\s,;&"'<>)\]}]/.test(s[end]!)) end++;
    }
    const value = s.slice(start, end);
    const bare = value.replace(/^["']|["']$/g, "");
    head.lastIndex = Math.max(end, m.index + name.length);
    if (bare === "" || MASK_TAG.test(bare) || /^(?:null|true|false)$/.test(bare)) continue;
    const wrap = quote === '"' || quote === "'" ? quote : "";
    out += s.slice(last, start) + wrap + MASKS.secret + wrap;
    last = end;
    bump(tally, "secret");
  }
  return out + s.slice(last);
}

// ---------------------------------------------------------------------------------------------------------------
// URLs
// ---------------------------------------------------------------------------------------------------------------

const OPERATOR = /^((?:not\.)?(?:eq|neq|gt|gte|lt|lte|like|ilike|match|imatch|in|is|cs|cd|ov|sl|sr|nxl|nxr|adj|fts|plfts|phfts|wfts)\.)([\s\S]+)$/;

function safeDecode(s: string): string {
  try {
    return decodeURIComponent(s);
  } catch {
    return s;
  }
}

/** Keeps the original spelling when nothing changed; otherwise writes the masked text with only the structural characters escaped. */
function emit(raw: string, decoded: string, out: string): string {
  return out === decoded ? raw : out.replace(/[&#%+ /?]/g, (c) => encodeURIComponent(c));
}

// ---------------------------------------------------------------------------------------------------------------

export interface Redactor {
  text(s: string, tally?: Tally): string;
  url(s: string, tally?: Tally): string;
  json(v: unknown, tally?: Tally): unknown;
  headers(h: Readonly<Record<string, string>>, tally?: Tally): { headers: Record<string, string>; dropped: string[] };
}

export interface RedactorOptions {
  /** Names or other literal strings to mask wherever they appear, for example the people in the scope file. */
  extraTerms?: readonly string[];
}

// Response headers worth keeping as evidence. Everything else is dropped by name; Set-Cookie and Authorization are never here.
const HEADER_ALLOW = new Set([
  "content-type", "content-length", "content-range", "content-encoding", "cache-control", "last-modified", "date",
  "server", "x-powered-by", "retry-after", "www-authenticate", "access-control-allow-origin",
  "access-control-allow-credentials", "vary", "location", "allow", "strict-transport-security",
  "x-content-type-options", "x-frame-options", "referrer-policy", "content-security-policy", "permissions-policy",
  "x-ratelimit-limit", "x-ratelimit-remaining", "x-ratelimit-reset", "ratelimit-limit", "ratelimit-remaining", "ratelimit-reset",
]);

function termRule(terms: readonly string[] | undefined): RegExp | null {
  if (terms === undefined || terms.length === 0) return null;
  if (terms.length > 200) throw new UsageError("extraTerms: at most 200 terms");
  const clean = terms.map((t) => {
    if (typeof t !== "string" || t.length < 2 || t.length > 100 || /[\p{Cc}\p{Cf}]/u.test(t)) {
      throw new UsageError("extraTerms: each term must be 2-100 characters without control characters");
    }
    return t.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  });
  clean.sort((a, b) => b.length - a.length);
  return new RegExp(`(?<![\\p{L}\\p{N}])(?:${clean.join("|")})(?![\\p{L}\\p{N}])`, "giu");
}

export function createRedactor(opts: RedactorOptions = {}): Redactor {
  const terms = termRule(opts.extraTerms);

  function plain(input: string, tally: Tally | undefined): string {
    let s = input;
    for (const rule of TEXT_RULES) {
      s = s.replace(rule.re, (m) => {
        const masked = rule.mask === undefined ? MASKS[rule.kind] : rule.mask(m);
        if (masked === null) return m;
        bump(tally, rule.kind);
        return masked;
      });
      if (rule.name === "vendor_token") s = maskAssignments(s, tally);
    }
    if (terms !== null) {
      s = s.replace(terms, () => {
        bump(tally, "name");
        return MASKS.name;
      });
    }
    return s;
  }

  function once(input: string, tally: Tally | undefined): string {
    // Full URLs inside text go through url() first, so ?apikey= and ?access_token= are seen as query parameters.
    const withUrls = input.replace(/(?<![A-Za-z0-9])https?:\/\/[^\s"'<>`\\^{}|]+/gi, (m) => {
      const trail = /[.,;:!?)]+$/.exec(m)?.[0] ?? "";
      const core = trail === "" ? m : m.slice(0, -trail.length);
      try {
        return url(core, tally) + trail;
      } catch {
        return m;
      }
    });
    return plain(withUrls, tally);
  }

  function text(input: string, tally?: Tally): string {
    if (typeof input !== "string") throw new RedactionError("text() needs a string");
    if (input.length > MAX_TEXT_CHARS) throw new RedactionError(`text longer than ${MAX_TEXT_CHARS} characters`);
    // Masking can expose something a pattern could not see before (a phone number that swallowed the digits in front of
    // "apikey="). Repeat until nothing changes, so text(text(x)) === text(x) always holds. Each pass only adds masks.
    let s = input;
    for (let pass = 0; pass < 4; pass++) {
      const next = once(s, tally);
      if (next === s) return s;
      s = next;
    }
    if (once(s, undefined) !== s) throw new RedactionError("redaction did not settle");
    return s;
  }

  function query(q: string, tally: Tally | undefined): string {
    return q
      .split("&")
      .map((pair) => {
        if (pair === "") return pair;
        const eq = pair.indexOf("=");
        const rawName = eq === -1 ? pair : pair.slice(0, eq);
        const name = safeDecode(rawName.replace(/\+/g, " "));
        const nameOut = emit(rawName, name, plain(name, tally));
        if (eq === -1) return nameOut;
        const rawValue = pair.slice(eq + 1);
        const value = safeDecode(rawValue.replace(/\+/g, " "));
        const kind = keyKind(name.split(".").pop() ?? name, "query");
        if (kind !== null && value !== "") {
          const op = OPERATOR.exec(value);
          const prefix = op?.[1] ?? "";
          const rest = op?.[2] ?? value;
          if (MASK_TAG.test(rest) || (prefix === "is." && /^(?:null|true|false|unknown)$/.test(rest))) return `${nameOut}=${rawValue}`;
          bump(tally, kind);
          return `${nameOut}=${emit(rawValue, value, prefix + MASKS[kind])}`;
        }
        return `${nameOut}=${emit(rawValue, value, plain(value, tally))}`;
      })
      .join("&");
  }

  function url(input: string, tally?: Tally): string {
    if (typeof input !== "string") throw new RedactionError("url() needs a string");
    if (input.length > 8192) throw new RedactionError("URL longer than 8192 characters");
    let u: URL;
    try {
      u = new URL(input);
    } catch {
      throw new RedactionError("URL could not be parsed; not storing it");
    }
    if (u.protocol !== "https:" && u.protocol !== "http:") throw new RedactionError(`URL scheme ${u.protocol} is not stored`);
    // Userinfo and the fragment are dropped outright.
    const path = u.pathname
      .split("/")
      .map((raw) => {
        const seg = safeDecode(raw);
        if (/^\d{6,}$/.test(seg)) {
          bump(tally, "id");
          return MASKS.id;
        }
        return emit(raw, seg, plain(seg, tally));
      })
      .join("/");
    const q = u.search === "" ? "" : `?${query(u.search.slice(1), tally)}`;
    return `${u.protocol}//${plain(u.host, tally)}${path}${q}`;
  }

  function stringValue(s: string, depth: number, budget: { nodes: number }, tally: Tally | undefined): string {
    const first = s.trimStart()[0];
    if ((first === "{" || first === "[") && s.length <= MAX_NESTED_JSON_CHARS && depth < MAX_DEPTH) {
      let parsed: unknown;
      try {
        parsed = JSON.parse(s);
      } catch {
        return text(s, tally);
      }
      // A JSON document stored as a string is still a document: `{"password":"x"}` is masked by key, not by luck.
      return JSON.stringify(walk(parsed, null, depth + 1, budget, tally));
    }
    return text(s, tally);
  }

  function walk(v: unknown, forced: Kind | null, depth: number, budget: { nodes: number }, tally: Tally | undefined): unknown {
    if (depth > MAX_DEPTH) throw new RedactionError(`document nests deeper than ${MAX_DEPTH} levels`);
    if (++budget.nodes > MAX_NODES) throw new RedactionError(`document has more than ${MAX_NODES} values`);
    if (v === null) return null;
    switch (typeof v) {
      case "string":
        if (forced !== null && v !== "") {
          bump(tally, forced);
          return MASKS[forced];
        }
        return stringValue(v, depth, budget, tally);
      case "number":
      case "boolean":
        if (forced !== null) {
          bump(tally, forced);
          return MASKS[forced];
        }
        // The text rules above only ever see strings. A number is a value too: a card number, a phone number written
        // without a plus, a national id or an account number is stored as a JSON number in plenty of schemas, under a
        // column name no list knows. Seven digits or more is an identifier, not a price or a count, so it is masked.
        if (typeof v === "number" && isLongInteger(v)) {
          const kind: Kind = isCardNumber(String(v)) ? "card" : "id";
          bump(tally, kind);
          return MASKS[kind];
        }
        return v;
      case "object": {
        if (Array.isArray(v)) return v.map((x) => walk(x, forced, depth + 1, budget, tally));
        // Null prototype, so a key called __proto__ is stored as a key and cannot rewrite the prototype.
        const out: Record<string, unknown> = Object.create(null) as Record<string, unknown>;
        for (const [k, val] of Object.entries(v as Record<string, unknown>)) {
          const kind = forced ?? keyKind(k, "json");
          const key = text(k, tally);
          if (kind === "secret") {
            // The whole value goes, whatever shape it has.
            if (val === null || typeof val === "boolean") out[key] = val; // "no password" and "has_token: true" are facts, not secrets
            else {
              bump(tally, "secret");
              out[key] = MASKS.secret;
            }
          } else {
            out[key] = walk(val, kind, depth + 1, budget, tally);
          }
        }
        return out;
      }
      default:
        throw new RedactionError(`cannot redact a value of type ${typeof v}`);
    }
  }

  function json(v: unknown, tally?: Tally): unknown {
    return walk(v, null, 0, { nodes: 0 }, tally);
  }

  // A redirect target can carry a token in its query. Relative targets are resolved against a placeholder host and cut back.
  function location(value: string, tally: Tally | undefined): string {
    if (/^https?:\/\//i.test(value)) return tryUrl(value, tally);
    if (value.startsWith("/") && !value.startsWith("//")) {
      const base = "https://relative.invalid";
      try {
        return url(new URL(value, base).href, tally).slice(base.length);
      } catch {
        /* falls through to plain text */
      }
    }
    return text(value.slice(0, 2048), tally);
  }

  function tryUrl(value: string, tally: Tally | undefined): string {
    try {
      return url(value, tally);
    } catch {
      return text(value.slice(0, 2048), tally);
    }
  }

  function headers(h: Readonly<Record<string, string>>, tally?: Tally): { headers: Record<string, string>; dropped: string[] } {
    const kept: Record<string, string> = {};
    const dropped: string[] = [];
    for (const [rawName, value] of Object.entries(h)) {
      const name = rawName.toLowerCase();
      if (!HEADER_ALLOW.has(name)) {
        if (dropped.length < MAX_DROPPED_HEADERS) dropped.push(text(name.slice(0, 64), tally));
        continue;
      }
      if (typeof value !== "string") throw new RedactionError(`header ${name} is not a string`);
      let out: string;
      if (name === "location") {
        out = location(value, tally);
      } else {
        out = text(value, tally);
      }
      kept[name] = out.length > MAX_HEADER_VALUE_CHARS ? `${out.slice(0, MAX_HEADER_VALUE_CHARS)}…` : out;
    }
    return { headers: kept, dropped };
  }

  return Object.freeze({ text, url, json, headers });
}
