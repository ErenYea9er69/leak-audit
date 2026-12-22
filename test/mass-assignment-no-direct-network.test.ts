import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const SRC = [resolve(HERE, "../../src/mass-assignment"), resolve(HERE, "../src/mass-assignment")].find((p) => {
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

describe("src/mass-assignment has no network or process access of its own", () => {
  const files = readdirSync(SRC).filter((f) => f.endsWith(".ts"));
  it("finds all Phase 6 source files", () => {
    assert.ok(files.length >= 3, `only found ${files.join(", ")} in ${SRC}`);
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
