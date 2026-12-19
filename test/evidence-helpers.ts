import { mkdtempSync, readdirSync, readFileSync, rmSync, lstatSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createLedger, parseScope, type GuardResponse, type Ledger, type LedgerOptions } from "../src/index.js";
import { NOW, scopeObject } from "./helpers.js";

export const IDX = new URL("../src/index.js", import.meta.url).href;
export const HELPERS = new URL("./helpers.js", import.meta.url).href;

export function tmp(): { dir: string; done: () => void } {
  const dir = mkdtempSync(join(tmpdir(), "st-evidence-"));
  return { dir, done: () => rmSync(dir, { recursive: true, force: true }) };
}

export function resp(over: Partial<GuardResponse> = {}): GuardResponse {
  return {
    requestId: 1,
    sentAt: NOW,
    method: "GET",
    url: "https://abcdefghijklmnopqrst.supabase.co/rest/v1/profiles?limit=2",
    status: 200,
    headers: { "content-type": "application/json" },
    body: JSON.stringify([{ id: 1, title: "hello" }]),
    truncated: false,
    ...over,
  };
}

/** A ledger on a fake clock that moves one second per call. */
export function openLedger(dir: string, extra: LedgerOptions = {}): Ledger {
  let t = NOW;
  return createLedger(parseScope(scopeObject()), { dir, now: () => (t += 1000), ...extra });
}

function walk(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? walk(join(dir, e.name)) : [join(dir, e.name)]));
}

/** Every byte under dir, so a test can prove a secret is nowhere on disk. */
export function allBytes(dir: string): string {
  return walk(dir).map((f) => `${f}\n${readFileSync(f, "latin1")}`).join("\n");
}

/** File names and contents, to prove a failed call changed nothing. */
export function snapshot(dir: string): string {
  return walk(dir)
    .sort()
    .filter((f) => !f.endsWith(".lock"))
    .map((f) => `${f}:${lstatSync(f).size}:${readFileSync(f).toString("base64")}`)
    .join("\n");
}
