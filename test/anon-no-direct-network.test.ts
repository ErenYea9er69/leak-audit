import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

// Phase 4 sends nothing itself. Every request goes through the Phase 1 guard by way of the Phase 3 fetcher. This reads the
// real source files of src/anon and fails if one of them could open a connection or run a program on its own.

const HERE = dirname(fileURLToPath(import.meta.url));
const SRC = [resolve(HERE, "../../src/anon"), resolve(HERE, "../src/anon")].find((p) => {
  try {
    return readdirSync(p).length > 0;
  } catch {
    return false;
  }
})!;

const FORBIDDEN: [RegExp, string][] = [
  [/\bfetch\s*\(/, "fetch("],
  [/\bXMLHttpRequest\b/, "XMLHttpRequest"],
  [/\bWebSocket\b/, "WebSocket"],
  [/from\s+["'](?:node:)?(?:http|https|http2|net|tls|dns|dgram|child_process|worker_threads|cluster|undici)["']/, "a network or process module import"],
  [/\bimport\s*\(/, "dynamic import()"],
  [/\brequire\s*\(/, "require()"],
  [/\beval\s*\(|\bnew Function\s*\(/, "eval"],
  [/\bprocess\.binding\b|\bglobalThis\.fetch\b/, "indirect network access"],
];

describe("src/anon has no network or process access of its own", () => {
  const files = readdirSync(SRC).filter((f) => f.endsWith(".ts"));
  it("finds the Phase 4 source files", () => {
    assert.ok(files.length >= 6, `only found ${files.join(", ")} in ${SRC}`);
  });
  for (const f of files) {
    it(f, () => {
      const text = readFileSync(join(SRC, f), "utf8")
        .split("\n")
        .filter((l) => !/^\s*(\/\/|\*|\/\*)/.test(l))
        .join("\n");
      for (const [re, what] of FORBIDDEN) assert.ok(!re.test(text), `${f} contains ${what}`);
    });
  }
});
