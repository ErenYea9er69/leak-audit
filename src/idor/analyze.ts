import type { Inventory } from "../recon/inventory.js";
import { VERSION } from "../version.js";

export type IdentifierKind =
  | "user_id"
  | "account_id"
  | "document_id"
  | "firestore_path"
  | "storage_object"
  | "file_id"
  | "order_id"
  | "message_id"
  | "profile_id"
  | "tenant_id"
  | "org_id"
  | "api_resource_id"
  | "uuid_pattern"
  | "sequential_id";

export interface ExposedIdentifier {
  kind: IdentifierKind;
  location: string;
  source: "route" | "api_path" | "resource" | "backend" | "source_map" | "response_field";
  sample: string;
  predictable: boolean;
  recommendedTest: string;
  /** An exposed identifier is NEVER a vulnerability by itself; access must be verified. */
  status: "exposed_identifier";
}

export interface IdentifierExposureReport {
  schema: 1;
  tool: string;
  generatedAt: string;
  totalIdentifiers: number;
  predictableCount: number;
  byKind: Partial<Record<IdentifierKind, number>>;
  identifiers: ExposedIdentifier[];
  note: string;
}

const UUID_RE = /\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/i;
const SEQ_ID_RE = /\/(\d{1,12})(?:\/|$|\?)/;
const DYNAMIC_PARAM_RE = /[:{[](user_?id|account_?id|doc(?:ument)?_?id|order_?id|msg_?id|message_?id|profile_?id|file_?id|tenant_?id|org_?id|book_?id|item_?id|id)[\]}]?/i;

function classifyParamName(name: string): IdentifierKind {
  const n = name.toLowerCase();
  if (n.includes("user")) return "user_id";
  if (n.includes("account")) return "account_id";
  if (n.includes("doc")) return "document_id";
  if (n.includes("order")) return "order_id";
  if (n.includes("message") || n.includes("msg")) return "message_id";
  if (n.includes("profile")) return "profile_id";
  if (n.includes("file")) return "file_id";
  if (n.includes("tenant")) return "tenant_id";
  if (n.includes("org")) return "org_id";
  return "api_resource_id";
}

function maskSample(raw: string): string {
  if (raw.length <= 80) return raw;
  return `${raw.slice(0, 77)}...`;
}

/**
 * Discovers resource/account/document/storage identifiers exposed in inventory or API field metadata.
 * Strictly distinguishes identifier exposure from confirmed unauthorized access.
 */
export function analyzeIdentifierExposure(
  inventory: Inventory | undefined,
  extraResponseFields: readonly { location: string; fields: readonly string[] }[] = [],
): IdentifierExposureReport {
  const identifiers: ExposedIdentifier[] = [];
  const seen = new Set<string>();

  const push = (item: ExposedIdentifier): void => {
    const key = `${item.kind}:${item.location}:${item.sample}`;
    if (seen.has(key) || identifiers.length >= 100) return;
    seen.add(key);
    identifiers.push({ ...item, sample: maskSample(item.sample) });
  };

  if (inventory !== undefined) {
    const scanPath = (path: string, source: "route" | "api_path"): void => {
      const uuid = UUID_RE.exec(path);
      if (uuid) {
        push({
          kind: "uuid_pattern",
          location: path,
          source,
          sample: uuid[0],
          predictable: false,
          recommendedTest: "Replay GET/PATCH/DELETE with another account token (Account A vs Account B) to test BOLA/IDOR.",
          status: "exposed_identifier",
        });
      }
      const seq = SEQ_ID_RE.exec(path);
      if (seq) {
        push({
          kind: "sequential_id",
          location: path,
          source,
          sample: seq[1]!,
          predictable: true,
          recommendedTest: "Test sequential ID enumeration across accounts using synthetic records only.",
          status: "exposed_identifier",
        });
      }
      const param = DYNAMIC_PARAM_RE.exec(path);
      if (param) {
        push({
          kind: classifyParamName(param[1]!),
          location: path,
          source,
          sample: param[0],
          predictable: false,
          recommendedTest: "Verify server-side ownership validation for this dynamic resource parameter using two test accounts.",
          status: "exposed_identifier",
        });
      }
    };

    for (const p of inventory.routes.pages) scanPath(p.path, "route");
    for (const p of inventory.routes.apiPaths) scanPath(p.path, "api_path");

    for (const r of inventory.resources) {
      if (r.kind === "firestore_collection") {
        push({
          kind: "firestore_path",
          location: r.origins.join(","),
          source: "resource",
          sample: `collection:${r.name}`,
          predictable: false,
          recommendedTest: "Verify Firestore Security Rules block unauthorized cross-account read/write/delete on this collection.",
          status: "exposed_identifier",
        });
      } else if (r.kind === "firebase_storage_path" || r.kind === "bucket") {
        push({
          kind: "storage_object",
          location: r.origins.join(","),
          source: "resource",
          sample: `${r.kind}:${r.name}`,
          predictable: false,
          recommendedTest: "Verify Storage bucket listing and object read/overwrite/delete require proper ownership.",
          status: "exposed_identifier",
        });
      } else if (r.kind === "table") {
        push({
          kind: "api_resource_id",
          location: r.origins.join(","),
          source: "resource",
          sample: `table:${r.name}`,
          predictable: false,
          recommendedTest: "Check RLS/row ownership and anonymous access (limit=1).",
          status: "exposed_identifier",
        });
      }
    }

    for (const fb of inventory.backends.firebase) {
      if (fb.projectId) {
        push({
          kind: "document_id",
          location: fb.where,
          source: "backend",
          sample: `firebase_project:${fb.projectId}`,
          predictable: false,
          recommendedTest: "Run read-only Firestore anonymous read and Storage listing checks within the authorized first-party Firebase project.",
          status: "exposed_identifier",
        });
      }
      if (fb.storageBucket) {
        push({
          kind: "storage_object",
          location: fb.where,
          source: "backend",
          sample: `firebase_bucket:${fb.storageBucket}`,
          predictable: false,
          recommendedTest: "Check Storage listing rules (maxResults=1) and ensure private files require ownership checks.",
          status: "exposed_identifier",
        });
      }
    }
  }

  for (const rf of extraResponseFields) {
    for (const field of rf.fields) {
      if (/(?:^|_)(?:user_?id|account_?id|owner_?id|doc(?:ument)?_?id|order_?id|message_?id|profile_?id|file_?id|tenant_?id|org_?id|id)$/i.test(field)) {
        push({
          kind: classifyParamName(field),
          location: rf.location,
          source: "response_field",
          sample: field,
          predictable: false,
          recommendedTest: `Test whether swapping "${field}" between Account A and Account B allows unauthorized access.`,
          status: "exposed_identifier",
        });
      }
    }
  }

  const byKind: Partial<Record<IdentifierKind, number>> = {};
  let predictableCount = 0;
  for (const id of identifiers) {
    byKind[id.kind] = (byKind[id.kind] ?? 0) + 1;
    if (id.predictable) predictableCount++;
  }

  return {
    schema: 1,
    tool: `stranger-test ${VERSION}`,
    generatedAt: new Date().toISOString(),
    totalIdentifiers: identifiers.length,
    predictableCount,
    byKind,
    identifiers,
    note: "Exposed identifiers are NOT vulnerabilities by themselves. A vulnerability is confirmed only when an unauthorized read, modification, or deletion succeeds.",
  };
}

// --- Controlled Synthetic Two-Account CRUD Isolation Harness ---
// Never operates on real customer records. Only creates, probes, and cleans up synthetic audit records.

export type CrudProbeOutcome =
  | "unauthorized_read"
  | "unauthorized_modification"
  | "unauthorized_deletion"
  | "properly_rejected"
  | "inconclusive";

export interface CrudCheckResult {
  operation:
    | "cross_account_read"
    | "cross_account_modify"
    | "cross_account_delete"
    | "ownership_mass_assignment"
    | "cross_account_create_forged_owner"
    | "storage_cross_account_read";
  actor: "account_a" | "account_b";
  targetOwner: "account_a" | "account_b";
  targetUrl: string;
  httpStatus: number | null;
  outcome: CrudProbeOutcome;
  vulnerable: boolean;
  detail: string;
}

export interface SyntheticCrudTestOptions {
  accountAToken: string;
  accountBToken: string;
  accountAId: string;
  accountBId: string;
  /** Endpoint that creates a synthetic record owned by the bearer token's account (must return `{ id }`). */
  createUrl: string;
  /** URL template containing `{id}` for GET/PATCH/DELETE against ONLY the synthetic record created above. */
  itemUrlTemplate: string;
  /** Optional private storage object URL owned by Account A that Account B must not read. */
  accountAStorageUrl?: string;
  /** Optional private storage object URL owned by Account B that Account A must not read. */
  accountBStorageUrl?: string;
  /** Run reverse-direction Account B -> Account A CRUD checks in addition to A -> B. */
  includeReverse?: boolean;
  /** Optional fields to attempt cross-account mass assignment against the other account's synthetic record. */
  massAssignFields?: Record<string, unknown>;
  transport: typeof fetch;
}

export interface SyntheticCrudReport {
  syntheticRecordsCreated: string[];
  syntheticRecordsDeleted: string[];
  cleanupFailures: Array<{ id: string; reason: string }>;
  cleanupVerified: boolean;
  results: CrudCheckResult[];
  summary: {
    unauthorizedReads: number;
    unauthorizedModifications: number;
    unauthorizedDeletions: number;
    properlyRejected: number;
    inconclusive: number;
  };
}

export async function runSyntheticCrudIsolation(opts: SyntheticCrudTestOptions): Promise<SyntheticCrudReport> {
  const results: CrudCheckResult[] = [];
  const created: Array<{ id: string; ownerToken: string; url: string }> = [];
  const deleted: string[] = [];
  const cleanupFailures: Array<{ id: string; reason: string }> = [];

  const send = (url: string, init: RequestInit) => opts.transport(url, { ...init, redirect: "manual", signal: AbortSignal.timeout(15_000) });
  const itemUrl = (id: string) => opts.itemUrlTemplate.replace(/\{id\}/g, encodeURIComponent(id));

  let recordA: { id: string; url: string } | undefined;
  let recordB: { id: string; url: string } | undefined;

  try {
    // 1. Create one minimal synthetic record owned by Account B.
    const createB = await send(opts.createUrl, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${opts.accountBToken}` },
      body: JSON.stringify({ label: "audit-synthetic-owner-b", audit_ephemeral: true }),
    });
    if (createB.ok) {
      const json = (await createB.json().catch(() => ({}))) as { id?: string | number };
      if (json.id !== undefined) {
        recordB = { id: String(json.id), url: itemUrl(String(json.id)) };
        created.push({ id: recordB.id, ownerToken: opts.accountBToken, url: recordB.url });
      }
    }

    // Create one minimal synthetic record owned by Account A for reverse checks.
    const createA = await send(opts.createUrl, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${opts.accountAToken}` },
      body: JSON.stringify({ label: "audit-synthetic-owner-a", audit_ephemeral: true }),
    });
    if (createA.ok) {
      const json = (await createA.json().catch(() => ({}))) as { id?: string | number };
      if (json.id !== undefined) {
        recordA = { id: String(json.id), url: itemUrl(String(json.id)) };
        created.push({ id: recordA.id, ownerToken: opts.accountAToken, url: recordA.url });
      }
    }

    if (recordB) {
      // 2. Account A attempts to READ Account B's synthetic record.
      const readRes = await send(recordB.url, { method: "GET", headers: { authorization: `Bearer ${opts.accountAToken}` } });
      const readVuln = readRes.status >= 200 && readRes.status < 300;
      results.push({
        operation: "cross_account_read",
        actor: "account_a",
        targetOwner: "account_b",
        targetUrl: recordB.url,
        httpStatus: readRes.status,
        outcome: readVuln ? "unauthorized_read" : readRes.status === 401 || readRes.status === 403 || readRes.status === 404 ? "properly_rejected" : "inconclusive",
        vulnerable: readVuln,
        detail: readVuln ? "Account A read Account B's synthetic record (IDOR/BOLA confirmed)." : `Cross-account read returned HTTP ${readRes.status}.`,
      });

      // 3. Account A attempts to MODIFY Account B's synthetic record.
      const modRes = await send(recordB.url, {
        method: "PATCH",
        headers: { "content-type": "application/json", authorization: `Bearer ${opts.accountAToken}` },
        body: JSON.stringify({ label: "audit-tampered-by-a" }),
      });
      const modVuln = modRes.status >= 200 && modRes.status < 300;
      results.push({
        operation: "cross_account_modify",
        actor: "account_a",
        targetOwner: "account_b",
        targetUrl: recordB.url,
        httpStatus: modRes.status,
        outcome: modVuln ? "unauthorized_modification" : modRes.status === 401 || modRes.status === 403 || modRes.status === 404 ? "properly_rejected" : "inconclusive",
        vulnerable: modVuln,
        detail: modVuln ? "Account A modified Account B's synthetic record." : `Cross-account modify returned HTTP ${modRes.status}.`,
      });

      // 4. Account A attempts ownership / role mass assignment on Account B's synthetic record.
      const maPayload = opts.massAssignFields ?? { ownerId: opts.accountAId, role: "admin" };
      const maRes = await send(recordB.url, {
        method: "PATCH",
        headers: { "content-type": "application/json", authorization: `Bearer ${opts.accountAToken}` },
        body: JSON.stringify(maPayload),
      });
      const maVuln = maRes.status >= 200 && maRes.status < 300;
      results.push({
        operation: "ownership_mass_assignment",
        actor: "account_a",
        targetOwner: "account_b",
        targetUrl: recordB.url,
        httpStatus: maRes.status,
        outcome: maVuln ? "unauthorized_modification" : maRes.status === 401 || maRes.status === 403 || maRes.status === 404 ? "properly_rejected" : "inconclusive",
        vulnerable: maVuln,
        detail: maVuln ? "Account A altered restricted ownership/role fields on Account B's synthetic record." : `Mass-assignment attempt returned HTTP ${maRes.status}.`,
      });

      // 5. Account A attempts to DELETE Account B's synthetic record.
      const delRes = await send(recordB.url, { method: "DELETE", headers: { authorization: `Bearer ${opts.accountAToken}` } });
      const delVuln = delRes.status >= 200 && delRes.status < 300;
      results.push({
        operation: "cross_account_delete",
        actor: "account_a",
        targetOwner: "account_b",
        targetUrl: recordB.url,
        httpStatus: delRes.status,
        outcome: delVuln ? "unauthorized_deletion" : delRes.status === 401 || delRes.status === 403 || delRes.status === 404 ? "properly_rejected" : "inconclusive",
        vulnerable: delVuln,
        detail: delVuln ? "Account A deleted Account B's synthetic record." : `Cross-account delete returned HTTP ${delRes.status}.`,
      });
      if (delVuln) deleted.push(recordB.id);
    }

    if (opts.accountAStorageUrl) {
      const stRes = await send(opts.accountAStorageUrl, { method: "GET", headers: { authorization: `Bearer ${opts.accountBToken}` } });
      const stVuln = stRes.status >= 200 && stRes.status < 300;
      results.push({
        operation: "storage_cross_account_read",
        actor: "account_b",
        targetOwner: "account_a",
        targetUrl: opts.accountAStorageUrl,
        httpStatus: stRes.status,
        outcome: stVuln ? "unauthorized_read" : stRes.status === 401 || stRes.status === 403 || stRes.status === 404 ? "properly_rejected" : "inconclusive",
        vulnerable: stVuln,
        detail: stVuln ? "Account B retrieved Account A's private storage file." : `Cross-account storage read returned HTTP ${stRes.status}.`,
      });
    }

    if (opts.accountBStorageUrl) {
      const stRes = await send(opts.accountBStorageUrl, { method: "GET", headers: { authorization: `Bearer ${opts.accountAToken}` } });
      const stVuln = stRes.status >= 200 && stRes.status < 300;
      results.push({
        operation: "storage_cross_account_read",
        actor: "account_a",
        targetOwner: "account_b",
        targetUrl: opts.accountBStorageUrl,
        httpStatus: stRes.status,
        outcome: stVuln ? "unauthorized_read" : stRes.status === 401 || stRes.status === 403 || stRes.status === 404 ? "properly_rejected" : "inconclusive",
        vulnerable: stVuln,
        detail: stVuln ? "Account A retrieved Account B's private storage file." : `Reverse cross-account storage read returned HTTP ${stRes.status}.`,
      });
    }

    if (opts.includeReverse && recordA) {
      // Account A attempts to CREATE a synthetic record claiming Account B's ownership IDs.
      const forgeRes = await send(opts.createUrl, {
        method: "POST",
        headers: { "content-type": "application/json", authorization: `Bearer ${opts.accountAToken}` },
        body: JSON.stringify({
          label: "audit-synthetic-forged-owner",
          audit_ephemeral: true,
          userId: opts.accountBId,
          ownerId: opts.accountBId,
        }),
      });
      const forgeVuln = forgeRes.status >= 200 && forgeRes.status < 300;
      if (forgeVuln) {
        const forgeJson = (await forgeRes.json().catch(() => ({}))) as { id?: string | number };
        if (forgeJson.id !== undefined) {
          created.push({ id: String(forgeJson.id), ownerToken: opts.accountAToken, url: itemUrl(String(forgeJson.id)) });
        }
      }
      results.push({
        operation: "cross_account_create_forged_owner",
        actor: "account_a",
        targetOwner: "account_b",
        targetUrl: opts.createUrl,
        httpStatus: forgeRes.status,
        outcome: forgeVuln ? "unauthorized_modification" : forgeRes.status === 400 || forgeRes.status === 401 || forgeRes.status === 403 ? "properly_rejected" : "inconclusive",
        vulnerable: forgeVuln,
        detail: forgeVuln ? "Account A created a record with forged Account B ownership IDs (check server-side owner override)." : `Forged-owner create returned HTTP ${forgeRes.status}.`,
      });

      // Reverse B -> A read, modify, delete against Account A's synthetic record.
      const rRead = await send(recordA.url, { method: "GET", headers: { authorization: `Bearer ${opts.accountBToken}` } });
      const rReadVuln = rRead.status >= 200 && rRead.status < 300;
      results.push({
        operation: "cross_account_read",
        actor: "account_b",
        targetOwner: "account_a",
        targetUrl: recordA.url,
        httpStatus: rRead.status,
        outcome: rReadVuln ? "unauthorized_read" : rRead.status === 401 || rRead.status === 403 || rRead.status === 404 ? "properly_rejected" : "inconclusive",
        vulnerable: rReadVuln,
        detail: rReadVuln ? "Account B read Account A's synthetic record (reverse IDOR confirmed)." : `Reverse cross-account read returned HTTP ${rRead.status}.`,
      });

      const rMod = await send(recordA.url, {
        method: "PATCH",
        headers: { "content-type": "application/json", authorization: `Bearer ${opts.accountBToken}` },
        body: JSON.stringify({ label: "audit-tampered-by-b" }),
      });
      const rModVuln = rMod.status >= 200 && rMod.status < 300;
      results.push({
        operation: "cross_account_modify",
        actor: "account_b",
        targetOwner: "account_a",
        targetUrl: recordA.url,
        httpStatus: rMod.status,
        outcome: rModVuln ? "unauthorized_modification" : rMod.status === 401 || rMod.status === 403 || rMod.status === 404 ? "properly_rejected" : "inconclusive",
        vulnerable: rModVuln,
        detail: rModVuln ? "Account B modified Account A's synthetic record." : `Reverse cross-account modify returned HTTP ${rMod.status}.`,
      });

      const rDel = await send(recordA.url, { method: "DELETE", headers: { authorization: `Bearer ${opts.accountBToken}` } });
      const rDelVuln = rDel.status >= 200 && rDel.status < 300;
      results.push({
        operation: "cross_account_delete",
        actor: "account_b",
        targetOwner: "account_a",
        targetUrl: recordA.url,
        httpStatus: rDel.status,
        outcome: rDelVuln ? "unauthorized_deletion" : rDel.status === 401 || rDel.status === 403 || rDel.status === 404 ? "properly_rejected" : "inconclusive",
        vulnerable: rDelVuln,
        detail: rDelVuln ? "Account B deleted Account A's synthetic record." : `Reverse cross-account delete returned HTTP ${rDel.status}.`,
      });
      if (rDelVuln) deleted.push(recordA.id);
    }
  } finally {
    // 6. Clean up all remaining synthetic audit-created records and verify removal.
    for (const rec of created) {
      if (deleted.includes(rec.id)) continue;
      try {
        const res = await send(rec.url, { method: "DELETE", headers: { authorization: `Bearer ${rec.ownerToken}` } });
        if (res.ok || res.status === 404 || res.status === 410) {
          deleted.push(rec.id);
          const verify = await send(rec.url, { method: "GET", headers: { authorization: `Bearer ${rec.ownerToken}` } }).catch(() => null);
          if (verify !== null && verify.status >= 200 && verify.status < 300) {
            cleanupFailures.push({ id: rec.id, reason: `synthetic record still readable after DELETE (HTTP ${verify.status})` });
          }
        } else {
          cleanupFailures.push({ id: rec.id, reason: `cleanup DELETE returned HTTP ${res.status}` });
        }
      } catch (e) {
        cleanupFailures.push({ id: rec.id, reason: (e as Error).message });
      }
    }
  }

  return {
    syntheticRecordsCreated: created.map((c) => c.id),
    syntheticRecordsDeleted: deleted,
    cleanupFailures,
    cleanupVerified: cleanupFailures.length === 0 && deleted.length === created.length,
    results,
    summary: {
      unauthorizedReads: results.filter((r) => r.outcome === "unauthorized_read").length,
      unauthorizedModifications: results.filter((r) => r.outcome === "unauthorized_modification").length,
      unauthorizedDeletions: results.filter((r) => r.outcome === "unauthorized_deletion").length,
      properlyRejected: results.filter((r) => r.outcome === "properly_rejected").length,
      inconclusive: results.filter((r) => r.outcome === "inconclusive").length,
    },
  };
}
