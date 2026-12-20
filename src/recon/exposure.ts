import { createHash } from "node:crypto";

// Exposed-file probe: the list of well-known paths that should never answer a stranger, and the rules that decide
// whether an answer is real. Pure functions; recon.ts sends the requests.
//
// The hard part is not asking, it is believing the answer. A single-page app on Vercel, Netlify or any "serve index.html
// for every path" host answers `/.env` with status 200 and the home page. So a path counts as exposed only when the
// CONTENT has the shape of the file (a .env has KEY=value lines, a .git/HEAD has `ref: refs/...`), and a header-only
// verdict (used for archives and dumps, which are never downloaded) is "likely" and is dropped when the answer is
// byte-for-byte what a made-up path gets. File contents are examined in memory and never stored: a verdict keeps names
// and counts (the NAMES of variables in an .env, never their values).

export type ExposureKind = "env_file" | "git_repo" | "backup_archive" | "sql_dump" | "package_manifest" | "npmrc" | "compose_file" | "ds_store" | "dev_server" | "api_docs" | "directory_listing" | "debug_endpoint";
export type ProbeMode = "text" | "binary";

export interface ExposureProbe {
  path: string;
  kind: ExposureKind;
  mode: ProbeMode;
  /** Largest body worth reading to verify content, in bytes. Binary probes are never read. */
  maxRead: number;
}

const K = 1024;
const text = (path: string, kind: ExposureKind, maxRead = 64 * K): ExposureProbe => ({ path, kind, mode: "text", maxRead });
const bin = (path: string, kind: ExposureKind): ExposureProbe => ({ path, kind, mode: "binary", maxRead: 0 });

export const EXPOSURE_PROBES: readonly ExposureProbe[] = [
  text("/.env", "env_file"),
  text("/.env.local", "env_file"),
  text("/.env.production", "env_file"),
  text("/.env.development", "env_file"),
  text("/.env.backup", "env_file"),
  text("/.git/HEAD", "git_repo"),
  text("/.git/config", "git_repo"),
  text("/.git/index", "git_repo"),
  text("/package.json", "package_manifest", 256 * K),
  text("/.npmrc", "npmrc"),
  text("/docker-compose.yml", "compose_file", 256 * K),
  bin("/.DS_Store", "ds_store"),
  bin("/backup.zip", "backup_archive"),
  bin("/backup.tar.gz", "backup_archive"),
  bin("/site.zip", "backup_archive"),
  bin("/www.zip", "backup_archive"),
  text("/dump.sql", "sql_dump", K * K),
  text("/db.sql", "sql_dump", K * K),
  text("/backup.sql", "sql_dump", K * K),
  text("/database.sql", "sql_dump", K * K),
  text("/@vite/client", "dev_server", K * K),
  text("/debug", "debug_endpoint", 256 * K),
  text("/_debug", "debug_endpoint", 256 * K),
  text("/phpinfo.php", "debug_endpoint", 256 * K),
  text("/actuator/env", "debug_endpoint", 256 * K),
  text("/server-status", "debug_endpoint", 256 * K),
  text("/swagger.json", "api_docs", K * K),
  text("/openapi.json", "api_docs", K * K),
  text("/api-docs", "api_docs", K * K),
  text("/v3/api-docs", "api_docs", K * K),
  text("/docs", "api_docs", K * K),
  text("/redoc", "api_docs", K * K),
  text("/swagger-ui/", "api_docs", K * K),
  text("/uploads/", "directory_listing", 256 * K),
  text("/files/", "directory_listing", 256 * K),
  text("/backup/", "directory_listing", 256 * K),
  text("/assets/", "directory_listing", 256 * K),
  text("/static/", "directory_listing", 256 * K),
  text("/images/", "directory_listing", 256 * K),
];

/** Paths used to learn how the host answers something that does not exist. */
export function baselinePaths(nonce: string): string[] {
  return [`/stranger-test-${nonce}`, `/stranger-test-${nonce}.zip`, `/.stranger-test-${nonce}`];
}

export interface Answer {
  status: number;
  /** Lowercase media type without parameters, "" when absent. */
  contentType: string;
  /** Content-Length for a HEAD, byte length of the body for a GET. null when unknown. */
  bytes: number | null;
  /** sha256 of the body when the answer was a GET. */
  sha256?: string;
}

export const bodyHash = (body: string): string => createHash("sha256").update(body).digest("hex");

export function answerOf(status: number, headers: Readonly<Record<string, string>>, body: string | null): Answer {
  const contentType = (headers["content-type"] ?? "").split(";")[0]!.trim().toLowerCase();
  const declared = headers["content-length"] !== undefined && /^\d{1,12}$/.test(headers["content-length"]) ? Number(headers["content-length"]) : null;
  // The size the server declared wins when there is one: a HEAD answer has only that, and a body read as text is not the
  // size of the file (a zip decoded as UTF-8 changes length; a compressed page is read after decoding). Comparing like
  // with like is what lets a catch-all answer be recognised from a HEAD.
  return { status, contentType, bytes: declared ?? (body !== null ? Buffer.byteLength(body) : null), ...(body !== null ? { sha256: bodyHash(body) } : {}) };
}

/** true when `a` is what the host gives to a path that does not exist: same media type and size (and hash, when both have one). */
export function isFallback(a: Answer, baselines: readonly Answer[]): boolean {
  return baselines.some((b) => b.status === a.status && b.contentType === a.contentType && b.bytes !== null && a.bytes !== null && b.bytes === a.bytes && (a.sha256 === undefined || b.sha256 === undefined || a.sha256 === b.sha256));
}

/** Kinds whose real answer is an HTML page, so an HTML body is not proof of a catch-all for them. */
export const expectsHtmlPage = (kind: ExposureKind): boolean => kind === "api_docs" || kind === "directory_listing" || kind === "debug_endpoint";

export const isHtml = (contentType: string, body: string | null): boolean =>
  contentType === "text/html" || contentType === "application/xhtml+xml" || (body !== null && /^[\s\uFEFF]*<(?:!doctype html|html)/i.test(body.slice(0, 256)));

// --- Content verifiers ------------------------------------------------------------------------------------------

export interface Verified {
  /** What the content is, in a few words. */
  detail: string;
  /** Names (never values) worth listing: variables of an .env, the name field of a package.json. */
  names?: string[];
  /** Counts of things inside, e.g. { variables: 12, secretNamed: 3 }. */
  counts?: Record<string, number>;
}

const ENV_LINE = /^[ \t]{0,8}(?:export[ \t]{1,8})?([A-Za-z_][A-Za-z0-9_.]{0,80})[ \t]{0,8}=/;
const SECRET_NAME = /SECRET|PASSWORD|PASSWD|PRIVATE|SERVICE_?ROLE|TOKEN|API_?KEY|ACCESS_?KEY|CREDENTIAL|DATABASE_URL|DSN/i;

/** A .env file: most of its non-comment lines are NAME=value. */
function verifyEnv(body: string): Verified | null {
  const names: string[] = [];
  let lines = 0;
  let envLines = 0;
  for (const raw of body.slice(0, 64 * K).split(/\r?\n/)) {
    const line = raw.trim();
    if (line === "" || line.startsWith("#")) continue;
    if (++lines > 2000) break;
    const m = ENV_LINE.exec(line);
    if (m !== null) {
      envLines++;
      if (names.length < 40) names.push(m[1]!);
    }
  }
  if (envLines === 0 || envLines * 2 < lines) return null;
  return { detail: "environment file (NAME=value lines)", names, counts: { variables: envLines, secretNamed: names.filter((n) => SECRET_NAME.test(n)).length } };
}

function verifyGit(path: string, body: string): Verified | null {
  if (path.endsWith("/HEAD")) return /^(?:ref: refs\/[A-Za-z0-9._/-]{1,200}|[0-9a-f]{40})[ \t\r\n]*$/.test(body.slice(0, 512)) ? { detail: "git HEAD (repository metadata)" } : null;
  if (path.endsWith("/config")) {
    if (!/\[core\]/.test(body) || !/repositoryformatversion/.test(body)) return null;
    const credential = /url[ \t]*=[ \t]*https?:\/\/[^/\s@:]{1,100}:[^/\s@]{1,200}@/.test(body);
    return { detail: credential ? "git config with credentials in a remote URL" : "git config (repository metadata)", counts: { remotes: (body.match(/\[remote /g) ?? []).length, remoteWithCredentials: credential ? 1 : 0 } };
  }
  if (path.endsWith("/index")) return body.startsWith("DIRC") ? { detail: "git index (the file list of the repository)" } : null;
  return null;
}

function verifyPackageJson(body: string): Verified | null {
  try {
    const v: unknown = JSON.parse(body);
    if (typeof v !== "object" || v === null || Array.isArray(v)) return null;
    const o = v as Record<string, unknown>;
    if (o["name"] === undefined && o["dependencies"] === undefined && o["scripts"] === undefined) return null;
    const dep = (k: string): number => (typeof o[k] === "object" && o[k] !== null ? Object.keys(o[k] as object).length : 0);
    return { detail: "package.json (project manifest)", ...(typeof o["name"] === "string" ? { names: [o["name"].slice(0, 80)] } : {}), counts: { dependencies: dep("dependencies"), devDependencies: dep("devDependencies") } };
  } catch {
    return null;
  }
}

function verifyNpmrc(body: string): Verified | null {
  const lines = body.slice(0, 16 * K).split(/\r?\n/).map((l) => l.trim()).filter((l) => l !== "" && !l.startsWith("#") && !l.startsWith(";"));
  if (lines.length === 0 || !lines.every((l) => /^[@A-Za-z0-9_/.:-]{1,200}[ \t]*=/.test(l))) return null;
  const tokens = lines.filter((l) => /_authToken|_auth\b|_password/i.test(l)).length;
  return { detail: tokens > 0 ? ".npmrc with registry credentials" : ".npmrc (registry settings)", counts: { lines: lines.length, credentialLines: tokens } };
}

function verifyApiDocs(contentType: string, body: string): Verified | null {
  const head = body.slice(0, 4096);
  if (/"(?:openapi|swagger)"[ \t\r\n]{0,8}:[ \t\r\n]{0,8}"[0-9.]{1,10}"/.test(head) || /^(?:openapi|swagger):[ \t]*["']?[0-9.]{1,10}/m.test(head)) {
    return { detail: "OpenAPI/Swagger definition (lists the API's endpoints)", counts: { paths: (body.match(/"\/[A-Za-z0-9_{}\-/.]{0,100}"[ \t\r\n]{0,4}:[ \t\r\n]{0,4}\{/g) ?? []).length } };
  }
  if (isHtml(contentType, body) && /swagger-ui|SwaggerUIBundle|<redoc|redoc\.standalone|ReDoc/i.test(body.slice(0, 64 * K))) return { detail: "interactive API documentation page" };
  return null;
}

/**
 * Debug and diagnostics pages: a PHP info page, a Spring Boot actuator, Apache's server-status, a Werkzeug or Django debug
 * page, a framework error page with a stack trace. Each shape below is specific to its product, so an ordinary page that
 * merely contains the word "debug" does not count. Only a verdict and the product name are kept, never the page.
 */
function verifyDebug(body: string): Verified | null {
  const head = body.slice(0, 64 * K);
  if (/<title>[ \t\r\n]{0,8}phpinfo\(\)|PHP Version [0-9]+\.[0-9]+/i.test(head) && /Configuration|System|php\.ini/i.test(head)) return { detail: "PHP info page (server paths, configuration and environment)" };
  if (/"propertySources"[ \t\r\n]{0,8}:[ \t\r\n]{0,8}\[/.test(head) && /"activeProfiles"/.test(head)) return { detail: "Spring Boot actuator /env (configuration properties)" };
  if (/<title>[ \t\r\n]{0,8}Apache Status|Apache Server Status for/i.test(head)) return { detail: "Apache server-status (live requests and client addresses)" };
  if (/Werkzeug Debugger|werkzeug\.palletsprojects\.com|<title>[^<]{0,80}\/\/ Werkzeug/i.test(head)) return { detail: "Werkzeug debugger (interactive console)" };
  if (/You're seeing this error because you have <code>DEBUG = True<\/code>/i.test(head)) return { detail: "Django debug page (settings are shown on errors)" };
  if (/Traceback \(most recent call last\):|at [A-Za-z0-9_$.]{3,80}\([A-Za-z0-9_$.\/\\-]{1,120}:\d{1,6}:\d{1,6}\)\n\s+at /.test(head)) return { detail: "stack trace (code paths and library versions)" };
  return null;
}

const LISTING = /<title>[ \t\r\n]{0,8}(?:Index of \/|listing directory|Directory listing for|Files within)|<h1>[ \t\r\n]{0,8}Index of \/|Directory listing for \//i;

export function verifyContent(probe: ExposureProbe, contentType: string, body: string): Verified | null {
  switch (probe.kind) {
    case "env_file":
      return isHtml(contentType, body) ? null : verifyEnv(body);
    case "git_repo":
      return verifyGit(probe.path, body);
    case "package_manifest":
      return verifyPackageJson(body);
    case "npmrc":
      return isHtml(contentType, body) ? null : verifyNpmrc(body);
    case "compose_file":
      return !isHtml(contentType, body) && /^services:[ \t]*$/m.test(body.slice(0, 64 * K)) ? { detail: "docker-compose file (service and port layout)" } : null;
    case "sql_dump":
      return !isHtml(contentType, body) && /\b(?:CREATE[ \t]+TABLE|INSERT[ \t]+INTO|PostgreSQL database dump|DROP[ \t]+TABLE|COPY[ \t]+[A-Za-z_."]{1,80}[ \t]+\()/i.test(body.slice(0, 64 * K)) ? { detail: "SQL (schema or data dump)" } : null;
    case "dev_server":
      return /createHotContext|\/@vite\/|import\.meta\.hot/.test(body.slice(0, 64 * K)) && !isHtml(contentType, body) ? { detail: "Vite development server (serves source files and module graph)" } : null;
    case "api_docs":
      return verifyApiDocs(contentType, body);
    case "directory_listing":
      return LISTING.test(body.slice(0, 64 * K)) ? { detail: "directory listing (file names are public)" } : null;
    case "debug_endpoint":
      return verifyDebug(body);
    case "ds_store":
    case "backup_archive":
      return null; // binary: decided from headers only
  }
}

// --- Header-only verdicts for files that are not downloaded ------------------------------------------------------

const BINARY_TYPES: Record<string, readonly string[]> = {
  backup_archive: ["application/zip", "application/x-zip-compressed", "application/x-gzip", "application/gzip", "application/x-tar", "application/octet-stream", "application/x-7z-compressed", "application/x-bzip2", "binary/octet-stream"],
  ds_store: ["application/octet-stream", "binary/octet-stream", "application/x-ds-store"],
};

/** Whether a HEAD answer is believable as the named binary file. */
export function headSaysBinary(kind: ExposureKind, a: Answer): boolean {
  const types = BINARY_TYPES[kind];
  return types !== undefined && a.status === 200 && types.includes(a.contentType) && (a.bytes === null || a.bytes > 0);
}

export type ExposureStatus = "exposed" | "likely" | "not_exposed" | "inconclusive";

export interface ExposureResult {
  path: string;
  kind: ExposureKind;
  status: ExposureStatus;
  /** "content": the body had the shape of the file. "headers": only the response headers were read. "none": nothing proved it. */
  verified: "content" | "headers" | "none";
  httpStatus: number | null;
  contentType: string;
  bytes: number | null;
  /** Why the answer was or was not believed. */
  reason: string;
  detail?: string;
  names?: string[];
  counts?: Record<string, number>;
}
