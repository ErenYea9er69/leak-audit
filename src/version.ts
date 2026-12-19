import { readFileSync } from "node:fs";

// Resolved from dist/src/ at runtime, so it points at the package root both in the repo and when installed.
export const VERSION: string = (
  JSON.parse(readFileSync(new URL("../../package.json", import.meta.url), "utf8")) as { version: string }
).version;
