// Multi-backend read-only outside-in adapters (beyond Supabase):
// - Firebase Firestore & Storage
// - Generic GraphQL (introspection, alias/batch surface)
// - OpenAPI / Swagger schema parsing (route & missing-auth discovery)
// - Hasura GraphQL endpoint hints
// - Cloud object storage listing (S3, GCS, R2, Azure Blob XML/JSON classifiers)

export type AdapterBackend = "firebase" | "graphql" | "openapi" | "hasura" | "s3" | "gcs" | "r2" | "azure_blob";
export type AdapterSeverity = "critical" | "high" | "medium" | "low" | "info";

export interface AdapterFinding {
  id: string;
  backend: AdapterBackend;
  code: string;
  severity: AdapterSeverity;
  grade: "PROVEN" | "TRACED" | "LEAD";
  cwe: string;
  object: string;
  title: string;
  detail: string;
  remediation: string;
}

export interface AdapterProbeSpec {
  backend: AdapterBackend;
  method: "GET" | "POST";
  url: string;
  headers?: Record<string, string>;
  body?: string;
  note: string;
}

/** Builds a safe, bounded read-only probe for a discovered Firestore project/collection. */
export function buildFirestoreProbe(projectId: string, collection: string): AdapterProbeSpec {
  const cleanProj = projectId.replace(/[^a-z0-9-]/gi, "");
  const cleanCol = collection.replace(/[^a-z0-9_-]/gi, "");
  return {
    backend: "firebase",
    method: "GET",
    url: `https://firestore.googleapis.com/v1/projects/${cleanProj}/databases/(default)/documents/${cleanCol}?pageSize=1`,
    note: "Unauthenticated Firestore read probe (pageSize=1). Never writes or dumps documents.",
  };
}

/** Classifies a Firestore REST response without returning raw document values. */
export function classifyFirestoreResponse(
  projectId: string,
  collection: string,
  status: number,
  body: string,
): AdapterFinding | null {
  if (status !== 200) return null;
  try {
    const parsed = JSON.parse(body) as { documents?: { fields?: Record<string, unknown> }[] };
    const docs = parsed.documents;
    if (!Array.isArray(docs) || docs.length === 0) return null;
    const fieldNames = Object.keys(docs[0]?.fields ?? {}).slice(0, 12);
    const sensitive = fieldNames.some((k) => /(?:email|phone|token|secret|password|ssn|address|order|payment|card)/i.test(k));
    return {
      id: `firebase.firestore.${collection}`,
      backend: "firebase",
      code: "firestore_public_read",
      severity: sensitive ? "critical" : "high",
      grade: "PROVEN",
      cwe: "CWE-862",
      object: `${projectId}/${collection}`,
      title: `Unauthenticated visitor can read Firestore collection "${collection}"`,
      detail: `HTTP 200 returned ${docs.length} document(s) without auth. Observed field names: ${fieldNames.join(", ") || "(none)"}. Values are omitted.`,
      remediation: "Lock down firestore.rules with `allow read: if request.auth != null && request.auth.uid == resource.data.userId;` and deny wildcard reads.",
    };
  } catch {
    return null;
  }
}

/** Builds a safe Firebase Storage listing probe (no file download). */
export function buildFirebaseStorageProbe(bucket: string): AdapterProbeSpec {
  const clean = encodeURIComponent(bucket.trim());
  return {
    backend: "firebase",
    method: "GET",
    url: `https://firebasestorage.googleapis.com/v0/b/${clean}/o?maxResults=1`,
    note: "Checks whether unauthenticated callers can list objects in the Firebase Storage bucket.",
  };
}

/** Builds a safe GraphQL introspection probe (schema names only). */
export function buildGraphqlIntrospectionProbe(endpointUrl: string, backend: "graphql" | "hasura" = "graphql"): AdapterProbeSpec {
  return {
    backend,
    method: "POST",
    url: endpointUrl,
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ query: "{ __schema { queryType { name } mutationType { name } types { name kind } } }" }),
    note: "Safe read-only GraphQL introspection query (type names only, no data rows).",
  };
}

/** Classifies a GraphQL introspection response. */
export function classifyGraphqlIntrospection(
  endpointUrl: string,
  status: number,
  body: string,
  backend: "graphql" | "hasura" = "graphql",
): AdapterFinding | null {
  if (status !== 200) return null;
  try {
    const parsed = JSON.parse(body) as { data?: { __schema?: { types?: { name?: string }[]; mutationType?: { name?: string } | null } } };
    const schema = parsed.data?.__schema;
    if (!schema || !Array.isArray(schema.types)) return null;
    const userTypes = schema.types.map((t) => t.name ?? "").filter((n) => n && !n.startsWith("__"));
    const sensitive = userTypes.filter((n) => /(?:user|account|order|payment|invoice|secret|token|admin|message|credential)/i.test(n));
    return {
      id: `${backend}.introspection`,
      backend,
      code: "graphql_introspection_enabled",
      severity: sensitive.length > 0 ? "medium" : "low",
      grade: "PROVEN",
      cwe: "CWE-200",
      object: endpointUrl,
      title: `GraphQL introspection is enabled (${userTypes.length} types exposed${schema.mutationType ? ", mutations present" : ""})`,
      detail: `Unauthenticated introspection disclosed schema types${sensitive.length > 0 ? `, including sensitive names: ${sensitive.slice(0, 8).join(", ")}` : ""}.`,
      remediation: "Disable introspection in production and enforce field-level authorization, query depth limits, and alias/batch limits.",
    };
  } catch {
    return null;
  }
}

export interface ParsedOpenApiOperation {
  path: string;
  method: string;
  requiresAuth: boolean;
}

/** Extracts operations and missing-security hints from an OpenAPI / Swagger JSON document. */
export function analyzeOpenApiSpec(specUrl: string, jsonText: string): {
  operations: ParsedOpenApiOperation[];
  findings: AdapterFinding[];
} {
  let doc: Record<string, unknown>;
  try {
    doc = JSON.parse(jsonText) as Record<string, unknown>;
  } catch {
    return { operations: [], findings: [] };
  }
  const hasGlobalSecurity = Array.isArray(doc["security"]) && (doc["security"] as unknown[]).length > 0;
  const paths = doc["paths"];
  if (typeof paths !== "object" || paths === null) return { operations: [], findings: [] };

  const operations: ParsedOpenApiOperation[] = [];
  const findings: AdapterFinding[] = [];
  const unauthSensitive: string[] = [];

  for (const [path, rawItem] of Object.entries(paths as Record<string, unknown>)) {
    if (typeof rawItem !== "object" || rawItem === null) continue;
    for (const [method, rawOp] of Object.entries(rawItem as Record<string, unknown>)) {
      if (!["get", "post", "put", "patch", "delete"].includes(method.toLowerCase())) continue;
      if (typeof rawOp !== "object" || rawOp === null) continue;
      const op = rawOp as Record<string, unknown>;
      const hasOpSecurity = Array.isArray(op["security"]);
      const requiresAuth = hasOpSecurity ? (op["security"] as unknown[]).length > 0 : hasGlobalSecurity;
      operations.push({ path, method: method.toUpperCase(), requiresAuth });
      if (!requiresAuth && /(?:admin|users?|orders?|payments?|invoices?|accounts?|billing|secrets?|keys?|export|delete)/i.test(path)) {
        unauthSensitive.push(`${method.toUpperCase()} ${path}`);
      }
    }
  }

  if (operations.length > 0) {
    findings.push({
      id: "openapi.exposed",
      backend: "openapi",
      code: "openapi_spec_exposed",
      severity: "low",
      grade: "PROVEN",
      cwe: "CWE-200",
      object: specUrl,
      title: `OpenAPI/Swagger specification is publicly readable (${operations.length} operation(s))`,
      detail: "Public API specs give attackers an exact map of routes, methods, and parameters.",
      remediation: "Restrict internal OpenAPI/Swagger endpoints behind auth in production.",
    });
  }
  if (unauthSensitive.length > 0) {
    findings.push({
      id: "openapi.unauth_sensitive",
      backend: "openapi",
      code: "openapi_sensitive_route_no_security",
      severity: "medium",
      grade: "LEAD",
      cwe: "CWE-862",
      object: specUrl,
      title: `${unauthSensitive.length} sensitive API operation(s) lack declared security in OpenAPI`,
      detail: `Examples: ${unauthSensitive.slice(0, 6).join(", ")}. Confirm runtime auth enforcement.`,
      remediation: "Enforce authentication and role/ownership checks on every sensitive route handler.",
    });
  }
  return { operations, findings };
}

/** Classifies public S3 / GCS / R2 / Azure Blob XML or Firebase JSON bucket listing responses. */
export function classifyPublicBucketListing(
  bucketUrl: string,
  backend: "s3" | "gcs" | "r2" | "azure_blob" | "firebase",
  status: number,
  body: string,
): AdapterFinding | null {
  if (status !== 200) return null;
  if (backend === "firebase") {
    try {
      const parsed = JSON.parse(body) as { items?: { name?: string }[] };
      if (!Array.isArray(parsed.items)) return null;
      return {
        id: `storage.${backend}.list`,
        backend,
        code: "public_bucket_listing",
        severity: parsed.items.length > 0 ? "high" : "medium",
        grade: "PROVEN",
        cwe: "CWE-538",
        object: bucketUrl,
        title: `Public Firebase Storage bucket listing enabled (${parsed.items.length} object(s) visible)`,
        detail: "Unauthenticated callers can enumerate stored object names.",
        remediation: "Restrict `allow list:` in storage.rules to authorized owners/admins.",
      };
    } catch {
      return null;
    }
  }

  const isXmlListing = /<ListBucketResult\b/i.test(body) || /<EnumerationResults\b/i.test(body);
  if (!isXmlListing) return null;
  const keyMatches = body.match(/<(?:Key|Name)>[^<]+<\/(?:Key|Name)>/gi) ?? [];
  const hasSensitiveName = keyMatches.some((k) => /(?:invoice|id|passport|backup|\.sql|\.env|secret|dump|export|kyc)/i.test(k));
  return {
    id: `storage.${backend}.list`,
    backend,
    code: "public_bucket_listing",
    severity: hasSensitiveName ? "critical" : "high",
    grade: "PROVEN",
    cwe: "CWE-538",
    object: bucketUrl,
    title: `Public ${backend.toUpperCase()} bucket listing enabled (${keyMatches.length} object(s) visible)`,
    detail: `XML bucket listing returned object names without authentication${hasSensitiveName ? ", including sensitive-looking filenames" : ""}. Names are not dumped in full.`,
    remediation: "Disable public ListBucket/ListBlobs permissions and serve private objects only via short-lived signed URLs after auth checks.",
  };
}
