import { createGuard, parseScope, type Guard, type GuardOptions } from "../src/index.js";

export const NOW = Date.parse("2026-12-20T12:00:00Z");
export const REF = "abcdefghijklmnopqrst";
export const PROJECT = `https://${REF}.supabase.co`;

export function scopeObject(over: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    version: 1,
    authorization: {
      owner_name: "Acme Studio Ltd",
      owner_email: "owner@acme-studio.example",
      permission_ref: "SOW-2026-014",
      granted_on: "2026-12-15",
    },
    window: { start: "2026-12-18T00:00:00Z", end: "2027-01-10T00:00:00Z" },
    environment: "staging",
    targets: {
      hosts: ["app.acme-studio.example", "*.preview.acme-studio.example"],
      api_bases: ["https://api.acme-studio.example/v1"],
      supabase_projects: [REF],
    },
    allowed_actions: ["read", "canary_write"],
    canary_tables: ["canary_notes"],
    limits: { max_requests: 50, max_requests_per_second: 2 },
    emergency_contact: { name: "Jane Doe", email: "jane@acme-studio.example", phone: "+21620123456" },
    ...over,
  };
}

/** Fake clock plus a recording transport. The guard code under test is the real one. */
export function fakeEnv(startMs = NOW) {
  let t = startMs;
  const calls: { url: string; method: string; at: number; init: RequestInit }[] = [];
  const sleeps: number[] = [];
  const transport = (async (url: string | URL | Request, init?: RequestInit) => {
    calls.push({ url: String(url), method: init?.method ?? "GET", at: t, init: init ?? {} });
    return new Response(JSON.stringify([{ id: 1 }]), { status: 200, headers: { "content-type": "application/json" } });
  }) as typeof fetch;
  return {
    calls,
    sleeps,
    now: () => t,
    advance(ms: number) { t += ms; },
    options(extra: GuardOptions = {}): GuardOptions {
      return {
        transport,
        now: () => t,
        sleep: async (ms: number) => { sleeps.push(ms); t += ms; },
        ...extra,
      };
    },
  };
}

export function makeGuard(over: Record<string, unknown> = {}, extra: GuardOptions = {}): { guard: Guard; env: ReturnType<typeof fakeEnv> } {
  const env = fakeEnv();
  const guard = createGuard(parseScope(scopeObject(over)), env.options(extra));
  return { guard, env };
}
