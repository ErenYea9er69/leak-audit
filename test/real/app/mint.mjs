// Mints the anon key of the LAB project. The secret below belongs to the throwaway PostgreSQL lab of the tests and
// protects nothing; it is the same constant test/helpers/lab-project.ts uses to verify the key.
import { createHmac } from "node:crypto";
import { writeFileSync } from "node:fs";
export const LAB_REF = "strangertestlabprojx";
export const LAB_JWT_SECRET = "stranger-test-lab-secret-protects-nothing-0001";
const b64u = (s) => Buffer.from(s).toString("base64url");
const h = b64u(JSON.stringify({ alg: "HS256", typ: "JWT" }));
const p = b64u(JSON.stringify({ iss: "supabase", ref: LAB_REF, role: "anon", iat: 1700000000, exp: 2000000000 }));
const sig = createHmac("sha256", LAB_JWT_SECRET).update(`${h}.${p}`).digest("base64url");
writeFileSync(new URL("./src/config.js", import.meta.url), `export const SUPABASE_URL = "https://${LAB_REF}.supabase.co";\nexport const SUPABASE_ANON_KEY = "${h}.${p}.${sig}";\n`);
console.log("wrote src/config.js");
