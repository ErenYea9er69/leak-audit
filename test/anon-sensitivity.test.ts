import assert from "node:assert/strict";
import { after, describe, it } from "node:test";
import { classifySensitivity } from "../src/anon/sensitivity.js";
import { openLab, type OpenLab } from "./helpers/lab-suite.js";

// The rows come from the real datasets in the lab (Chinook, Pagila, the Pima diabetes study, the Titanic passenger list),
// read as the database owner so that the classifier is shown what a readable table would hand a stranger.

const opened: OpenLab = await openLab();

async function threeRows(schema: string, table: string): Promise<unknown[]> {
  const r = await opened.lab!.pool.query(`select * from "${schema}"."${table}" order by 1 limit 3`);
  return r.rows;
}

const cats = (s: ReturnType<typeof classifySensitivity>): string[] => [...s.categories].sort();

after(async () => {
  await opened.lab?.stop();
});

describe("classifySensitivity on rows of the real datasets", { skip: opened.skip }, () => {
  it("Chinook customer: contact details and a name, medium", async () => {
    const s = classifySensitivity(await threeRows("public", "customer"), "customer");
    for (const c of ["email", "phone", "address", "name"]) assert.ok(s.categories.includes(c as never), `missing ${c}: ${cats(s)}`);
    assert.equal(s.level, "medium");
  });

  it("Chinook employee: contact details and birth date", async () => {
    const s = classifySensitivity(await threeRows("public", "employee"), "employee");
    for (const c of ["email", "phone", "name"]) assert.ok(s.categories.includes(c as never), `missing ${c}: ${cats(s)}`);
    assert.equal(s.level, "medium");
  });

  it("Pagila staff: the password hash column puts it at high", async () => {
    const s = classifySensitivity(await threeRows("pagila", "staff"), "staff");
    assert.ok(s.categories.includes("credential"), cats(s).join());
    assert.equal(s.level, "high");
  });

  it("Pima diabetes study: health data, high", async () => {
    const s = classifySensitivity(await threeRows("public", "diabetes"), "diabetes");
    assert.ok(s.categories.includes("health"), cats(s).join());
    assert.equal(s.level, "high");
  });

  it("Titanic passengers: a name column, medium", async () => {
    const s = classifySensitivity(await threeRows("public", "passengers"), "passengers");
    assert.ok(s.categories.includes("name"), cats(s).join());
    assert.equal(s.level, "medium");
  });

  it("Chinook invoice: billing address and amounts", async () => {
    const s = classifySensitivity(await threeRows("public", "invoice"), "invoice");
    assert.ok(s.categories.includes("address"), cats(s).join());
    assert.ok(s.categories.includes("financial"), cats(s).join());
  });

  for (const t of ["track", "album", "artist", "genre", "playlist", "media_type"]) {
    it(`Chinook catalogue table ${t}: nothing sensitive`, async () => {
      const s = classifySensitivity(await threeRows("public", t), t);
      assert.deepEqual(s.categories, [], `${t}: ${cats(s)}`);
      assert.equal(s.level, "none");
    });
  }

  it("never returns a value from a row, only column names and categories", async () => {
    for (const [schema, t] of [["public", "customer"], ["public", "employee"], ["pagila", "staff"], ["public", "passengers"], ["public", "diabetes"]] as const) {
      const rows = await threeRows(schema, t);
      const out = JSON.stringify(classifySensitivity(rows, t));
      for (const row of rows as Record<string, unknown>[]) {
        for (const v of Object.values(row)) {
          if (typeof v === "string" && v.length >= 6) assert.ok(!out.includes(v), `${t}: a row value is in the classification`);
        }
      }
    }
  });

  it("reads at most three rows", async () => {
    const r = await opened.lab!.pool.query('select * from "public"."customer" order by 1');
    assert.ok(r.rows.length > 3);
    assert.equal(classifySensitivity(r.rows, "customer").rowsLooked, 3);
  });
});
