export * from "./errors.js";
export { createGuard, embedPaths } from "./guard.js";
export type { Approved, Guard, GuardOptions, GuardRequest, GuardResponse } from "./guard.js";
export { buildSimpleScopeDraft, assertWindowOpen, findDuplicateKey, loadScope, parseScope, windowBounds } from "./scope.js";
export { fileBudget, memoryBudget } from "./budget.js";
export type { BudgetStore, Reservation } from "./budget.js";
export { isPublicAddress } from "./resolve.js";
export { createPinnedTransport } from "./pinned.js";
export type { PinnedOptions, Transport } from "./pinned.js";
export type { Scope } from "./scope.js";
export { createRedactor, KINDS, MASKS } from "./redact.js";
export type { Kind, Redactor, RedactorOptions, Tally } from "./redact.js";
export { minimizeBody } from "./minimize.js";
export type { MinimizedBody, MinimizeOptions } from "./minimize.js";
export { createLedger } from "./ledger.js";
export { createRecorder } from "./recorder.js";
export type { Recorded, Recorder } from "./recorder.js";
export type { Ledger, LedgerOptions, RecordOptions } from "./ledger.js";
export { verifyLedger } from "./ledger-format.js";
export type { Line, RequestLine, VerifyReport } from "./ledger-format.js";
export type { PurgeOptions, PurgeResult } from "./purge.js";
export { runRecon } from "./recon/recon.js";
export type { ReconOptions } from "./recon/recon.js";
export { ReconAbort } from "./recon/fetcher.js";
export { summarize, writeInventoryFile } from "./recon/inventory.js";
export type { Handoff, Inventory, ReconResult } from "./recon/inventory.js";
export { runAnon, COMMON_TABLES, splitSuggestion } from "./anon/run.js";
export { readValidatedPublishableKey, validateSupabaseProjectUrl } from "./anon/key-env.js";
export type { ValidatedPublishableKey } from "./anon/key-env.js";
export type { AnonOptions } from "./anon/run.js";
export { classifyRead, classifyEndpoint, classifyControl, parseContentRange } from "./anon/classify.js";
export type { Classified, Answer } from "./anon/classify.js";
export { classifySensitivity } from "./anon/sensitivity.js";
export { buildReproduction, curlFor, headersFor } from "./anon/repro.js";
export type { RequestSpec, KeyMode } from "./anon/repro.js";
export { summarizeAnon, writeAnonReportFile, sanitizeReport } from "./anon/report.js";
export type { AnonReport, ResourceResult, Verdict, Outcome, Sensitivity, Category, SensitivityLevel } from "./anon/types.js";
export { runIsolation } from "./isolation/run.js";
export type { IsolationOptions } from "./isolation/run.js";
export { loadIsolationConfig, parseIsolationConfig } from "./isolation/config.js";
export { classifyIsolationProbe, classifyRoleControl, extractRecordIds } from "./isolation/classify.js";
export type { ClassifiedProbe, DifferentialInput } from "./isolation/classify.js";
export { sanitizeIsolationReport, summarizeIsolation, writeIsolationReportFile } from "./isolation/report.js";
export { DEFAULT_ROLE_ENV, ROLE_NAMES } from "./isolation/types.js";
export type {
  BaselineResult,
  BypassTarget,
  HorizontalTarget,
  IsolationConfig,
  IsolationReport,
  ProbeKind,
  ProbeOutcome,
  ProbeReproduction,
  ProbeResult,
  ProbeVerdict,
  ResolvedRole,
  RoleControl,
  RoleName,
  TenantTarget,
  VerticalTarget,
} from "./isolation/types.js";
export { runMassAssignment, summarizeMassAssignment } from "./mass-assignment/run.js";
export type { MassAssignmentOptions } from "./mass-assignment/run.js";
export type {
  ExposureFieldResult,
  FieldInjectionResult,
  FieldInjectionVerdict,
  MassAssignmentReport,
  MassAssignmentResult,
  MassAssignmentVerdict,
} from "./mass-assignment/types.js";
export type { MassAssignmentTarget } from "./isolation/types.js";
export { runInternals, summarizeInternals } from "./internals/run.js";
export type { InternalsOptions } from "./internals/run.js";
export { parseAdvisorOutput } from "./internals/advisor.js";
export { LIVE_CATALOG_SQL, analyzeLiveCatalog } from "./internals/catalog.js";
export type { LiveCatalogSnapshot } from "./internals/catalog.js";
export { analyzeSqlFiles } from "./internals/sql.js";
export { auditSecretKeyPaths } from "./internals/secret-paths.js";
export type {
  AdvisorLintInput,
  AnonCrossRef,
  FunctionEntry,
  GrantEntry,
  InternalsCategory,
  InternalsFinding,
  InternalsReport,
  InternalsSeverity,
  RlsCoverageEntry,
  SecretKeyPathEntry,
  SourceFileInput,
  SqlFileInput,
  ViewEntry,
} from "./internals/types.js";
export { runStorage, summarizeStorage } from "./storage/run.js";
export type { StorageOptions, StorageProbeTarget } from "./storage/run.js";
export { reviewStoragePolicies } from "./storage/policy.js";
export { analyzeSignedUrl, MAX_RECOMMENDED_TTL_SECONDS } from "./storage/signed-url.js";
export type {
  RealtimeAdapter,
  RealtimeProbeEvent,
  SignedUrlFinding,
  StorageBucketPolicy,
  StorageObjectProbeResult,
  StoragePolicyFinding,
  StorageReport,
  StorageSeverity,
  StorageVerdict,
} from "./storage/types.js";
export { runSecrets, summarizeSecrets } from "./secrets/run.js";
export type { SecretsOptions } from "./secrets/run.js";
export { scanTextForSecrets } from "./secrets/scan.js";
export type {
  ExposureWindow,
  GitHistoryEntry,
  RotationUrgency,
  SecretClassification,
  SecretPatternHit,
  SecretSeverity,
  SecretsReport,
  TextInputFile,
} from "./secrets/types.js";
export { runAuth, summarizeAuth } from "./auth/run.js";
export type { AuthOptions } from "./auth/run.js";
export { analyzeBundleTokenStorage, analyzeCacheHeaders, analyzeServerJwtAndAuth, analyzeSetCookieHeaders } from "./auth/checks.js";
export type { AuthSourceFile } from "./auth/checks.js";
export type {
  AuthCategory,
  AuthFinding,
  AuthReport,
  AuthSeverity,
  CookieCheckResult,
  RateLimitCheckResult,
} from "./auth/types.js";
export { buildAuditReport } from "./report/build.js";
export type { ReportOptions } from "./report/build.js";
export { renderHtml, renderMarkdown } from "./report/render.js";
export { cweForPhaseCode, scoreSeverity, severityRank } from "./report/scoring.js";
export type { AuditReport, EvidenceGrade, ReportFinding, ReportSeverity, ScopeAppendix } from "./report/types.js";
export { buildFixPlan } from "./fix/fixer.js";
export { diffReports, summarizeRetest } from "./fix/retest.js";
export { toSarif } from "./fix/sarif.js";
export type { SarifLog } from "./fix/sarif.js";
export type { FixPatch, FixPlan, RetestDiff, RetestDiffEntry, RetestStatus } from "./fix/types.js";
export { analyzeCors, analyzeWebHeaders, classifyCors, summarizeWebFindings } from "./web/checks.js";
export type { WebFinding, WebGrade, WebObservation, WebSeverity } from "./web/checks.js";
export { webCommand, WEB_DESCRIPTION, WEB_USAGE } from "./web/command.js";
export { isAgentConfigPath, scanAgentConfig } from "./secrets/agent-configs.js";
export type { AgentConfigFinding } from "./secrets/agent-configs.js";
export { matchAdvisories, parsePackageLock, runDeps, scanGitHubWorkflow, scanNextMiddlewareAuth, scanPackageJsonScripts, summarizeDeps } from "./deps/scan.js";
export type { AdvisoryRecord, DepsFinding, DepsGrade, DepsReport, DepsSeverity, ParsedDependency } from "./deps/types.js";
export { analyzeDnsSnapshot, summarizeDns } from "./dns/checks.js";
export type { DnsFinding, DnsGrade, DnsReport, DnsSeverity, DnsSnapshot } from "./dns/types.js";
export { analyzeAiSourceFile, analyzeMcpServer, runAiAudit, summarizeAi } from "./ai/checks.js";
export type { AiFinding, AiGrade, AiReport, AiSeverity, McpServerSnapshot, McpToolDescriptor } from "./ai/types.js";
export { runEgressAudit, summarizeEgress } from "./egress/checks.js";
export type { EgressFinding, EgressGrade, EgressReport, EgressSeverity, OAuthGrantSnapshot, OutboundVendorEvent } from "./egress/types.js";
export { collectLiveDnsSnapshot } from "./dns/live.js";
export { classifyCapturedRequests, crawlWithBrowser, extractKeysFromJsonText, extractQueryKeys } from "./browser/crawler.js";
export type { BrowserCrawlOptions, BrowserCrawlResult, CapturedBrowserRequest } from "./browser/crawler.js";
export { analyzeOpenApiSpec, buildFirebaseStorageProbe, buildFirestoreProbe, buildGraphqlIntrospectionProbe, classifyFirestoreResponse, classifyGraphqlIntrospection, classifyPublicBucketListing } from "./adapters/backends.js";
export type { AdapterBackend, AdapterFinding, AdapterProbeSpec, AdapterSeverity, ParsedOpenApiOperation } from "./adapters/backends.js";
export { buildAutoIsolationConfig } from "./isolation/auto.js";
export type { AutoIsolationOptions, AutoIsolationSummary } from "./isolation/auto.js";
export { buildAttackPlan } from "./agent/planner.js";
export type { AttackPlan, PlannedAction, PlannedActionKind, PlannerInput } from "./agent/planner.js";
export { probeLiveAiAndMcp } from "./ai/live.js";
export type { LiveAiProbeOptions, LiveAiProbeResult } from "./ai/live.js";
export { extractVendorEventsFromRequests } from "./egress/capture.js";
export { analyzeJwtClaims, analyzeOAuthAuthorizeUrl, compareEnumerationResponses, evaluateLogoutInvalidation } from "./auth/flows.js";
export { describeKeyCapability } from "./secrets/capability.js";
export type { KeyCapabilitySpec } from "./secrets/capability.js";
export { runBigModeAudit, auditCommand } from "./audit/command.js";
export type { AuditCommandOptions, BigModeRunResult } from "./audit/command.js";
export { createSessionAuth, isUrlInScope, loadScopeWithoutWindowCheck, resolveTargetUrlFromScope, verifyScopeAuthorization } from "./security/auth-context.js";
export type { SessionAuthOptions, SessionAuthState, VerifiedScopeContext, VerifiedScopeSummary, VerifyScopeOptions } from "./security/auth-context.js";
export { createBigModeMcpEngine, runMcpStdioServer } from "./mcp/server.js";
export type { BigModeMcpEngine } from "./mcp/server.js";
export { buildBigModeTools, formatToolError, toMcpToolDescriptor } from "./mcp/tools.js";
export type { McpProgressEvent, McpServerOptions, McpToolAnnotations, McpToolContext, McpToolDefinition, McpToolDescriptor as McpServerToolDescriptor, McpToolErrorPayload, McpToolResult } from "./mcp/types.js";
export { runAiAgentLoop } from "./agent/executor.js";
export type { AgentEventType, AgentProgressEvent, AgentRunOptions, AgentRunResult, AgentStepRecord, AgentStopReason, AgentToolInvoker } from "./agent/executor.js";
export { AgentDecisionSchema, createLlmClient, extractJsonObject, parseAgentDecision, resolveLlmConfig } from "./agent/llm.js";
export type { AgentDecision, LlmClient, LlmMessage, LlmProviderConfig, LlmResponse, ResolveLlmOptions } from "./agent/llm.js";
export {
  DEFAULT_FIRESTORE_COLLECTIONS,
  analyzeFirebaseRulesSource,
  assessFirebaseScope,
  runFirebaseAudit,
  summarizeFirebaseAudit,
} from "./firebase/audit.js";
export type {
  FirebaseAuditOptions,
  FirebaseAuditReport,
  FirebaseCheckResult,
  FirebaseProjectAssessment,
  FirebaseRulesFile,
  FirebaseScopeAssessment,
} from "./firebase/audit.js";
export { expandFirstPartyBackendScope } from "./security/first-party-scope.js";
export type { FirstPartyExpansionResult } from "./security/first-party-scope.js";
export { analyzeIdentifierExposure, runSyntheticCrudIsolation } from "./idor/analyze.js";
export type {
  CrudCheckResult,
  CrudProbeOutcome,
  ExposedIdentifier,
  IdentifierExposureReport,
  IdentifierKind,
  SyntheticCrudReport,
  SyntheticCrudTestOptions,
} from "./idor/analyze.js";
export type { FirstPartyEvidence, TempAccountsPolicy } from "./scope.js";
export {
  TempAuthConfigFileSchema,
  buildTempAccountIsolationConfig,
  classifyAccessResponse,
  detectAuthRequirement,
  hasWafChallengeHeaders,
  loadTempAuthConfig,
  resolveClientEnvTokens,
  runWithTempAccounts,
  summarizeConditionalAuth,
} from "./auth/conditional.js";
export type {
  AccessClassification,
  AccessClassificationEntry,
  AuthDetectionInput,
  AuthRequirementAssessment,
  CleanupReport,
  CleanupVerificationCheck,
  ConditionalAuthResult,
  TempAccountLifecycleOptions,
  TempAccountRecord,
} from "./auth/conditional.js";
export { detectStackAndEnvironment, summarizeStackDetection } from "./detect/stack.js";
export type {
  DeploymentEnvironment,
  DetectionConfidence,
  DetectionEvidence,
  ProviderCategory,
  ProviderDetection,
  RecommendedCheck,
  SkippedProviderCheck,
  StackDetectionInput,
  StackDetectionReport,
} from "./detect/stack.js";

