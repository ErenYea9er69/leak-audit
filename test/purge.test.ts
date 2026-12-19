import assert from "node:assert/strict";
import { existsSync, mkdirSync, readdirSync, readFileSync, symlinkSync, unlinkSync, writeFileSync, writeSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { LedgerWriteError, PurgeError, UsageError, verifyLedger } from "../src/index.js";
import { sha256 } from "../src/ledger-format.js";
import { NOW } from "./helpers.js";
import { allBytes, openLedger, resp, snapshot, tmp } from "./evidence-helpers.js";

const lines = (dir: string): Record<string, unknown>[] =>
  readFileSync(join(dir, "ledger.jsonl"), "utf8").split("\n").filter((l) => l !== "").map((l) => { try { return JSON.parse(l) as Record<string, unknown>; } catch { return { type: "torn" }; } });
const captures = (dir: string): string[] => readdirSync(join(dir, "captures")).sort();

function delivered(dir: string, text = "the report"): string {
  const p = join(dir, "report.pdf");
  writeFileSync(p, text);
  return p;
}

test("purge deletes the capture files, keeps every ledger line, and logs what was deleted and when", () => {
  const { dir, done } = tmp();
  try {
    let t = NOW;
    const l = openLedger(dir, { now: () => (t += 1000) });
    const entries = [1, 2, 3].map((i) => l.record(resp({ requestId: i, body: JSON.stringify([{ id: i, email: `u${i}@example.com` }]) })));
    assert.equal(captures(dir).length, 3);
    const before = readFileSync(join(dir, "ledger.jsonl"));

    const report = delivered(dir, "final report v1");
    const out = l.purge({ reportPath: report });

    assert.deepEqual(captures(dir), [], "raw captures are gone");
    assert.deepEqual(out.deleted, entries.map((e) => e.capture.file).sort());
    assert.equal(out.bytes, entries.reduce((n, e) => n + e.capture.bytes, 0));
    assert.equal(out.reportSha256, sha256("final report v1"));
    assert.deepEqual([out.orphans, out.modified, out.failed], [[], [], []]);

    const after = readFileSync(join(dir, "ledger.jsonl"));
    assert.ok(after.subarray(0, before.length).equals(before), "the ledger was not touched, only extended");
    const all = lines(dir);
    assert.deepEqual(all.map((x) => x["type"]), ["init", "request", "request", "request", "purge_begin", "purge_end"]);
    const begin = all[4]!;
    const end = all[5]!;
    assert.deepEqual(begin["files"], out.deleted, "the begin line names the files before they are deleted");
    assert.equal(begin["reportSha256"], sha256("final report v1"));
    assert.deepEqual(end["deleted"], out.deleted);
    assert.equal(end["purgeId"], begin["purgeId"]);
    assert.equal(end["ts"], new Date(t).toISOString(), "the line says when");
    assert.deepEqual([end["skipped"], end["remaining"]], [0, 0]);

    const v = verifyLedger(dir);
    assert.equal(v.ok, true, JSON.stringify(v));
    assert.deepEqual(v.warnings, []);
    assert.ok(!allBytes(dir).includes("u1@example.com"));
  } finally { done(); }
});

test("a capture that disappears without a purge line is a problem; one that a purge line accounts for is not", () => {
  const { dir, done } = tmp();
  try {
    const l = openLedger(dir);
    const a = l.record(resp({ requestId: 1 }));
    l.record(resp({ requestId: 2 }));
    unlinkSync(join(dir, "captures", a.capture.file));
    const v = l.verify();
    assert.equal(v.ok, false);
    assert.match(v.problems[0]!, /missing and no purge line accounts for it/);
    writeFileSync(join(dir, "captures", a.capture.file), "{}\n");
    assert.match(l.verify().problems[0]!, /does not match the hash/);
  } finally { done(); }
});

test("purge refuses to run before a report exists, and then deletes and writes nothing", () => {
  const { dir, done } = tmp();
  try {
    const l = openLedger(dir);
    l.record(resp());
    writeFileSync(join(dir, "empty.pdf"), "");
    mkdirSync(join(dir, "adir"));
    const before = snapshot(dir);
    assert.throws(() => l.purge({ reportPath: join(dir, "nope.pdf") }), PurgeError);
    assert.throws(() => l.purge({ reportPath: join(dir, "empty.pdf") }), PurgeError);
    assert.throws(() => l.purge({ reportPath: join(dir, "adir") }), PurgeError);
    assert.throws(() => l.purge({ reportPath: join(dir, "captures", captures(dir)[0]!) }), PurgeError);
    assert.throws(() => l.purge({ reportPath: join(dir, "ledger.jsonl") }), PurgeError, "the ledger is not a report");
    assert.throws(() => l.purge({ reportPath: join(dir, "ledger.lock") }), PurgeError);
    assert.throws(() => l.purge({ reportPath: "" }), UsageError);
    assert.throws(() => l.purge({} as never), UsageError);
    assert.equal(snapshot(dir), before);
    assert.equal(captures(dir).length, 1);
    assert.deepEqual(lines(dir).map((x) => x["type"]), ["init", "request"]);
  } finally { done(); }
});

test("only plain capture files are touched: foreign files, folders and symlinks stay, and a symlink's target is never followed", () => {
  const { dir, done } = tmp();
  try {
    const l = openLedger(dir);
    const e = l.record(resp());
    const outside = join(dir, "important.txt");
    writeFileSync(outside, "do not delete");
    const caps = join(dir, "captures");
    writeFileSync(join(caps, "notes.txt"), "mine");
    writeFileSync(join(caps, "000001-ZZZZZZZZ.json"), "wrong hex");
    writeFileSync(join(caps, "alice@example.com.json"), "name with an email in it");
    mkdirSync(join(caps, "000002-abcdef01.json"));
    let linked = true;
    try { symlinkSync(outside, join(caps, "000003-abcdef02.json")); } catch { linked = false; }
    const out = l.purge({ reportPath: delivered(dir) });
    assert.deepEqual(out.deleted, [e.capture.file]);
    assert.equal(out.skipped, linked ? 5 : 4);
    assert.equal(readFileSync(outside, "utf8"), "do not delete");
    assert.ok(existsSync(join(caps, "notes.txt")) && existsSync(join(caps, "000002-abcdef01.json")));
    assert.ok(!allBytes(join(dir)).includes("alice@example.com.json") || !readFileSync(join(dir, "ledger.jsonl"), "utf8").includes("alice"), "skipped names are counted, never written to the ledger");
    assert.ok(!readFileSync(join(dir, "ledger.jsonl"), "utf8").includes("alice"));
  } finally { done(); }
});

test("orphans and modified captures are deleted and named in the ledger", () => {
  const { dir, done } = tmp();
  try {
    const l = openLedger(dir);
    const a = l.record(resp({ requestId: 1 }));
    l.record(resp({ requestId: 2 }));
    writeFileSync(join(dir, "captures", a.capture.file), "edited by hand");
    writeFileSync(join(dir, "captures", "000099-0a0b0c0d.json"), "left behind by a crash");
    const out = l.purge({ reportPath: delivered(dir) });
    assert.equal(out.deleted.length, 3);
    assert.deepEqual(out.modified, [a.capture.file]);
    assert.deepEqual(out.orphans, ["000099-0a0b0c0d.json"]);
    assert.deepEqual(lines(dir).at(-1)!["modified"], [a.capture.file]);
    assert.equal(l.verify().ok, true);
  } finally { done(); }
});

test("purging twice is safe, and recording can continue afterwards", () => {
  const { dir, done } = tmp();
  try {
    const l = openLedger(dir);
    l.record(resp());
    const report = delivered(dir);
    l.purge({ reportPath: report });
    const second = l.purge({ reportPath: report });
    assert.deepEqual(second.deleted, []);
    l.record(resp({ requestId: 2 }));
    assert.equal(captures(dir).length, 1);
    l.purge({ reportPath: report });
    assert.equal(captures(dir).length, 0);
    assert.equal(l.verify().ok, true);
    assert.deepEqual(lines(dir).map((x) => x["type"]), ["init", "request", "purge_begin", "purge_end", "purge_begin", "purge_end", "request", "purge_begin", "purge_end"]);
  } finally { done(); }
});

test("a crash between the begin line and the end line is visible, and a second purge finishes the job", () => {
  const { dir, done } = tmp();
  try {
    let armed = 0;
    let writes = 0;
    const l = openLedger(dir, {
      write: (fd, data) => {
        if (armed > 0 && ++writes === armed) throw new Error("disk went away");
        return writeSync(fd, data);
      },
    });
    l.record(resp({ requestId: 1 }));
    l.record(resp({ requestId: 2 }));
    const report = delivered(dir);
    armed = 2; // write 1 is the begin line, write 2 would be the end line
    assert.throws(() => l.purge({ reportPath: report }), LedgerWriteError);
    assert.deepEqual(captures(dir), [], "the files were deleted before the end line failed");
    const v = verifyLedger(dir);
    assert.equal(v.ok, true, JSON.stringify(v));
    assert.match(v.warnings[0]!, /started and has no end line/);
    armed = 0;
    l.purge({ reportPath: report });
    assert.equal(l.verify().ok, true);
  } finally { done(); }
});

test("a folder named like a capture is skipped and never followed or removed", () => {
  const { dir, done } = tmp();
  try {
    const l = openLedger(dir);
    const a = l.record(resp({ requestId: 1 }));
    l.record(resp({ requestId: 2 }));
    unlinkSync(join(dir, "captures", a.capture.file));
    mkdirSync(join(dir, "captures", a.capture.file));
    writeFileSync(join(dir, "captures", a.capture.file, "x"), "x");
    const out = l.purge({ reportPath: delivered(dir) });
    assert.equal(out.skipped, 1);
    assert.equal(out.deleted.length, 1);
    assert.ok(existsSync(join(dir, "captures", a.capture.file, "x")));
  } finally { done(); }
});

test("when a file cannot be deleted, the end line says which and purge fails with exit 43", () => {
  const { dir, done } = tmp();
  try {
    const l = openLedger(dir, {
      remove: (p) => {
        if (p.includes("000002-")) throw Object.assign(new Error("denied"), { code: "EACCES" });
        unlinkSync(p);
      },
    });
    const a = l.record(resp({ requestId: 1 }));
    const b = l.record(resp({ requestId: 2 }));
    const err = (() => { try { l.purge({ reportPath: delivered(dir) }); } catch (e) { return e as PurgeError; } })();
    assert.ok(err instanceof PurgeError && err.exitCode === 43);
    assert.deepEqual(captures(dir), [b.capture.file]);
    const end = lines(dir).at(-1)!;
    assert.equal(end["type"], "purge_end");
    assert.deepEqual(end["deleted"], [a.capture.file]);
    assert.deepEqual(end["failed"], [{ file: b.capture.file, code: "EACCES" }]);
    assert.equal(l.verify().ok, true, "the undeleted capture still exists and still matches its hash");
  } finally { done(); }
});
