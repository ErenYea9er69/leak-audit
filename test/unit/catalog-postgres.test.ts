import assert from "node:assert/strict";
import test from "node:test";
import { PGlite } from "@electric-sql/pglite";
import { LIVE_CATALOG_SQL } from "../../src/internals/catalog.js";

test("live catalog SQL executes on PostgreSQL and captures effective Data API privileges", async () => {
  const db = new PGlite();
  try {
    await db.exec(`
      CREATE ROLE anon;
      CREATE ROLE authenticated;
      CREATE ROLE service_role;
      CREATE SCHEMA app_data;
      CREATE TABLE app_data.customer_notes (id integer PRIMARY KEY, note text);
      ALTER TABLE app_data.customer_notes ENABLE ROW LEVEL SECURITY;
      CREATE POLICY owner_read ON app_data.customer_notes FOR SELECT TO authenticated USING (true);
      GRANT USAGE ON SCHEMA app_data TO anon, authenticated;
      GRANT SELECT ON app_data.customer_notes TO anon;
      CREATE FUNCTION app_data.lookup_note(note_id integer) RETURNS text
        LANGUAGE sql SECURITY DEFINER SET search_path = app_data
        AS $$ SELECT note FROM app_data.customer_notes WHERE id = note_id $$;
      GRANT EXECUTE ON FUNCTION app_data.lookup_note(integer) TO anon;
    `);

    await db.exec("BEGIN READ ONLY");
    const result = await db.query<{ catalog: Record<string, unknown> }>(LIVE_CATALOG_SQL);
    await db.exec("COMMIT");

    const catalog = result.rows[0]?.catalog;
    assert.ok(catalog && typeof catalog === "object");
    assert.equal(catalog["transactionReadOnly"], true);

    const tables = catalog["tables"] as { schema: string; table: string; rlsEnabled: boolean }[];
    assert.ok(tables.some((row) => row.schema === "app_data" && row.table === "customer_notes" && row.rlsEnabled));

    const policies = catalog["policies"] as { schema: string; table: string; name: string }[];
    assert.ok(policies.some((row) => row.schema === "app_data" && row.table === "customer_notes" && row.name === "owner_read"));

    const grants = catalog["grants"] as { schema: string; object: string; objectKind: string; grantee: string; privilege: string; effective: boolean }[];
    assert.ok(grants.some((row) => row.schema === "app_data" && row.object === "customer_notes" && row.objectKind === "table" && row.grantee === "anon" && row.privilege === "SELECT" && row.effective));
    assert.ok(grants.some((row) => row.schema === "app_data" && row.object === "lookup_note(note_id integer)" && row.objectKind === "function" && row.grantee === "anon" && row.privilege === "EXECUTE" && row.effective));

    const functions = catalog["functions"] as { schema: string; name: string; identityArguments: string; securityDefiner: boolean; searchPathPinned: boolean }[];
    assert.ok(functions.some((row) => row.schema === "app_data" && row.name === "lookup_note" && row.identityArguments === "note_id integer" && row.securityDefiner && row.searchPathPinned));
  } finally {
    await db.close();
  }
});
