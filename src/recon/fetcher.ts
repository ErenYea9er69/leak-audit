import { BudgetExceededError, KillSwitchError, LedgerCorruptError, LedgerWriteError, OutOfScopeError, PlatformBlockedError, RedactionError, StrangerTestError, TransportError, WindowExpiredError, WindowNotOpenError, type ErrorCode } from "../errors.js";
import type { Guard } from "../guard.js";
import type { Recorder } from "../recorder.js";
import { resolveUrl } from "./html.js";

// The request layer of recon. Every request goes recorder -> guard -> transport; this file adds only what recon needs on
// top: a request cap of its own (recon must leave budget for the sections after it), a pre-check that skips URLs the
// scope does not cover without spending anything, manual redirects that are each judged by the guard, and a decision
// about which errors end the run and which only end one request.
//
// Ends the run: budget spent, kill switch, scope window closed, ledger unwritable or corrupt. Evidence integrity and
// the engagement's limits are not recon's to bargain with, so these stop everything and are rethrown as ReconAbort
// with the original code. Ends one request: a refusal for scope, a transport failure, a response that could not be
// redacted. Too many transport failures in a row also end the run: the target is down or is blocking us.

export class ReconAbort extends Error {
  readonly code: ErrorCode;
  constructor(code: ErrorCode, message: string) {
    super(message);
    this.name = "ReconAbort";
    this.code = code;
  }
}

/** "unknown": the run was stopped (kill switch or window) before this could be checked. Later sections treat it as not in scope. */
export type LiveReach = "in_scope" | "out_of_scope" | "platform_blocked" | "invalid";
export type Reach = LiveReach | "unknown";
export type SkipReason = "out_of_scope" | "platform_blocked" | "request_cap" | "failed" | "unrecordable" | "refused";

export interface Got {
  /** The URL that finally answered (after redirects). */
  url: string;
  status: number;
  headers: Record<string, string>;
  body: string;
  truncated: boolean;
  /** URLs passed through on the way, in order. */
  hops: string[];
}

export type Outcome = { ok: true; got: Got } | { ok: false; why: SkipReason; code?: ErrorCode };

export interface SkipRecord {
  url: string;
  why: SkipReason;
  step: string;
}

export interface GetOptions {
  method?: "GET" | "HEAD";
  /** Redirects to follow, each checked against the scope. Default 0. */
  follow?: number;
  headers?: Record<string, string>;
}

export interface RequestOptions {
  method: "GET" | "HEAD" | "OPTIONS" | "POST";
  /** JSON only for the explicitly guard-approved read-only POST endpoints. */
  body?: string;
  headers?: Record<string, string>;
  /** Redirects to follow, each checked against the scope. Default 0. */
  follow?: number;
}

export interface Fetcher {
  get(url: string, step: string, opts?: GetOptions): Promise<Outcome>;
  request(url: string, step: string, opts: RequestOptions): Promise<Outcome>;
  reach(url: string): LiveReach;
  /** Requests recon has attempted so far (every attempt counts, including failures). */
  readonly spent: number;
  readonly cap: number;
  remaining(): number;
  /** Like reach, for describing a result after the run: never throws, answers "unknown" when the run was stopped. */
  scopeOf(url: string): Reach;
  readonly skipped: readonly SkipRecord[];
}

export interface FetcherOptions {
  guard: Guard;
  recorder: Recorder;
  /** Most requests this recon may attempt. */
  maxRequests: number;
  /** Transport failures in a row that end the run. Default 6. */
  maxConsecutiveFailures?: number;
}

const REDIRECTS = new Set([301, 302, 303, 307, 308]);

export function createFetcher(opts: FetcherOptions): Fetcher {
  const { guard, recorder } = opts;
  const failLimit = opts.maxConsecutiveFailures ?? 6;
  const skipped: SkipRecord[] = [];
  let spent = 0;
  let failures = 0;

  const reach = (url: string): LiveReach => {
    try {
      guard.evaluate({ url });
      return "in_scope";
    } catch (e) {
      if (e instanceof OutOfScopeError) return "out_of_scope";
      if (e instanceof PlatformBlockedError) return "platform_blocked";
      if (e instanceof WindowExpiredError || e instanceof WindowNotOpenError || e instanceof KillSwitchError) throw abortOf(e);
      return "invalid";
    }
  };

  const scopeOf = (url: string): Reach => {
    try {
      return reach(url);
    } catch (e) {
      if (e instanceof ReconAbort) return "unknown";
      throw e;
    }
  };

  function abortOf(e: StrangerTestError): ReconAbort {
    return new ReconAbort(e.code, e.message);
  }

  const skip = (url: string, why: SkipReason, step: string, code?: ErrorCode): Outcome => {
    skipped.push({ url, why, step });
    return { ok: false, why, ...(code !== undefined ? { code } : {}) };
  };

  return {
    reach,
    scopeOf,
    get spent() {
      return spent;
    },
    get cap() {
      return opts.maxRequests;
    },
    remaining: () => Math.max(0, opts.maxRequests - spent),
    get skipped() {
      return skipped;
    },
    async get(url, step, o = {}) {
      return this.request(url, step, { method: o.method ?? "GET", ...(o.headers !== undefined ? { headers: o.headers } : {}), ...(o.follow !== undefined ? { follow: o.follow } : {}) });
    },
    async request(url, step, o) {
      const follow = o.follow ?? 0;
      const method = o.method;
      const hops: string[] = [];
      const visited = new Set<string>([url]);
      let current = url;
      for (let hop = 0; hop <= follow; hop++) {
        const where = reach(current);
        if (where !== "in_scope") return skip(current, where === "invalid" ? "refused" : where, step);
        if (spent >= opts.maxRequests) return skip(current, "request_cap", step);
        spent++;
        let res;
        try {
          res = (await recorder.request({
            method,
            url: current,
            ...(o.headers !== undefined ? { headers: o.headers } : {}),
            ...(o.body !== undefined ? { body: o.body } : {}),
          }, { correlationId: hop === 0 ? step : `${step}.r${hop}` })).response;
        } catch (e) {
          if (e instanceof BudgetExceededError || e instanceof KillSwitchError || e instanceof WindowExpiredError || e instanceof WindowNotOpenError || e instanceof LedgerWriteError || e instanceof LedgerCorruptError) throw abortOf(e);
          if (e instanceof RedactionError) return skip(current, "unrecordable", step, e.code);
          if (e instanceof TransportError) {
            if (++failures >= failLimit) throw new ReconAbort("TRANSPORT", `${failures} requests in a row failed in transit; the target is unreachable or is blocking this client`);
            return skip(current, "failed", step, e.code);
          }
          if (e instanceof StrangerTestError) return skip(current, "refused", step, e.code);
          throw e;
        }
        failures = 0;
        const location = res.headers["location"];
        if (REDIRECTS.has(res.status) && hop < follow && location !== undefined) {
          const next = resolveUrl(location, current);
          if (next === null || visited.has(next)) {
            return { ok: true, got: { url: current, status: res.status, headers: res.headers, body: res.body, truncated: res.truncated, hops } };
          }
          visited.add(next);
          hops.push(next);
          current = next;
          continue;
        }
        return { ok: true, got: { url: current, status: res.status, headers: res.headers, body: res.body, truncated: res.truncated, hops } };
      }
      return skip(current, "refused", step);
    },
  };
}
