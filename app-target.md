Goal
Prove what a stranger, a signed-up user, another customer, a connected third-party service, or an AI agent can read, change, run, or spend in a web app. Show the evidence, rank the damage, give the fix, and retest it.
One engine, any stack. Frontends: React/Next.js, Vue/Nuxt, SvelteKit, plain SPA. Backends: Node, Python, PHP, Go, Rails. Data: Supabase, Firebase, plain Postgres/MySQL, MongoDB, PostgREST/Hasura/GraphQL. Payments: Stripe, Paddle, Lemon Squeezy. AI: OpenAI, Anthropic, Gemini, OpenRouter, gateways like LiteLLM, self-hosted models, MCP servers and agents. The scanner fingerprints the stack first, then runs the matching checks — it is not tied to one vendor.
Why this product (verified 2025–2026 evidence)
Finding
What to build
Vulnerability exploitation is now the #1 breach entry point at 31%, ahead of stolen credentials at 13% (Verizon DBIR 2026).
Match frameworks and packages against known flaws; rescan when new ones appear.
Attackers use agentic frameworks (HexStrike AI, ARTEX, CAIRN, PentAGI) in live intrusions, and LLM pipelines weaponize patches within days — PaperCut was exploited at scale 4 days after disclosure (Google GTIG, Nov 2026).
Assume every deployed app is found and probed within hours. Monitoring and fast retests are core, not extras.
React2Shell: CVSS 10.0 unauthenticated RCE in React Server Components, one HTTP request, mass-exploited since Dec 2025 (Wiz). Next.js shipped 13 advisories in May 2026; since Dec 2026 Vercel no longer classifies middleware bypasses as vulnerabilities.
Framework n-day checks from lockfiles; flag apps whose only auth is Next.js middleware.
57% of reachable Supabase-backed apps (2,096 of 3,680, inside a 30,998-app passive scan) let a stranger read a table without logging in; 394 exposed tables named like users/profiles/orders (Reeve, Aug 2026).
Make data access the main module. Some public tables are intentional — prove harm, don't guess.
One vibe-coded app (Moltbook) leaked 1.5M API keys, 35k emails and private messages through an open Supabase database with the key in public client code (Wiz, Feb 2026).
Combine secret detection + data access into one confirmed, ranked finding.
28.65M new secrets hit public GitHub in 2025 (+34%); AI-service secrets rose 81% to 1.27M; MCP config files held 24,008 unique secrets, 2,117 still valid; AI-assisted commits leak at ~2× the baseline rate (GitGuardian, Mar 2026).
Detect AI provider keys, gateway keys and agent config files, not just classic cloud keys.
7,973 live remote MCP servers measured: 40.55% expose tools with no authentication; all 119 OAuth-enabled servers tested had at least one flaw (325 total, 9 CVEs), 96.6% had dynamic-client-registration flaws (arXiv 2605.22333, May 2026).
Discover MCP endpoints; test auth, registration and tool exposure.
LLMjacking: stolen AI credentials produced single-day bills over $100k, up to $1M per victim; access is resold through underground "LLM Mixers"; ~175k Ollama servers are internet-exposed (GTIG/Mandiant Nov 2026; SentinelOne+Censys Jan 2026; Sysdig Jun 2026).
Treat money abuse as a first-class finding: open AI endpoints, missing per-user caps, spendable keys.
Shai-Hulud 2.0: self-replicating npm worm via preinstall scripts, 25k+ repos, hits Zapier/PostHog/Postman; 59% of compromised machines were CI runners (Datadog, Nov 2025; GitGuardian).
Supply-chain module: install scripts, unpinned actions, git-history secrets.
Stolen OAuth tokens of connected SaaS apps (Salesloft Drift → Gainsight → Salesforce customer data) drove a year of SaaS supply-chain breaches (Mandiant, Aug 2025; CSA, Jul 2026).
Audit third-party integrations and OAuth scopes, not just your own code.
Discord (~70k government IDs via a Zendesk support vendor, Oct 2025) and OpenAI (API user profiles via Mixpanel, Nov 2025) were breached through vendors, not their own apps.
Map what data leaves to analytics/support/chat vendors.
n8n "Ni8mare": CVSS 10.0 unauthenticated RCE via webhook content-type confusion, fixed Jan 2026 (Horizon3).
Discover automation/AI panels (n8n, Langflow, Flowise) on subdomains and version-check them.
Public Google API keys became spendable when a project enabled Gemini — 2,863 live keys found; Google now auto-blocks leaked keys (BleepingComputer, Feb 2026).
Judge a key by what it can do, not by its prefix.
Supabase: legacy anon/service_role keys deprecated early 2027 (docs); new tables need explicit grants (new projects Apr 28, 2026; existing projects Oct 30, 2026 — changelog). Grants do not replace RLS.
Detect both key formats; check grants and policies together.
Vendor samples are not random. Use these numbers to set priorities, never to advertise a risk rate.
Assume this attacker
Machine-speed discovery. Agentic scanners find new deployments and probe every known weakness within hours. Your users ship daily with AI tools; the gap between deploy and probe is near zero.
Keys are money, not just data. A leaked AI key or an open AI endpoint runs up a bill without exposing a single row. Attackers resell the compute.
Side doors. The app may be fine while its analytics, support widget or a connected OAuth app leaks its data.
Agents as confused deputies. Prompt injection through tickets, forms, emails or web pages makes an agent leak data or run tools (Supabase MCP service_role leak via a support ticket — General Analysis, Jul 2025; EchoLeak zero-click in M365 Copilot — arXiv; ForcedLeak in Agentforce used a $5 expired allowlisted domain for exfiltration — Sep 2025).
Agent configs are execution hooks. A DPRK-linked group modified .claude/settings.json in victim repos so starting Claude Code downloaded a backdoor (GTIG, Nov 2026). Config files are code.
What can leak or be abused
Target
Examples
What an attacker does
Server secrets
DB URLs, Supabase secret/service_role, Stripe sk_live_, AWS/GCP keys, private keys
Reads or changes everything the key allows
AI credentials
OpenAI, Anthropic, Gemini, DeepSeek, OpenRouter, Groq, LiteLLM/gateway keys, vector DB keys
Spends your money, reads files/embeddings, resells access
Agent files
.cursor/mcp.json, .claude/settings.json (hooks), MCP configs, agent logs/memory
Steals tokens for DB/GitHub/Slack; plants execution hooks
Build output
Source maps, server code in client bundles, RSC/hydration payloads, preview deployments
Finds hidden routes, internal fields, secrets
Database
Missing RLS, using (true) policies, security definer functions, views, Realtime; Firebase rules; open Mongo/Atlas
Dumps or edits user data
Storage
Public buckets (S3/GCS/Azure/Firebase/Supabase), guessable names, long-lived signed URLs, backups
Downloads invoices, IDs, uploads
APIs
GraphQL introspection, OpenAPI files, over-fetching responses
Reads data the screen never shows
Accounts
JWTs in localStorage, weak reset, open signup, missing OAuth state
Takes over accounts
Permissions
ID swap, role/plan in request body, admin routes
Reads other customers' data, upgrades for free
Money flows
Unsigned webhooks, browser-sent prices, reusable coupons, unlimited OTP/AI calls
Free paid features; inflates your bill
AI features
Prompt injection, cross-tenant retrieval, over-privileged tools, raw-HTML output
Makes the model leak data or act
Integrations
Over-scoped OAuth apps, PII sent to analytics/support vendors
Steals data without touching your app
Supply chain
Malicious npm packages, preinstall scripts, unpinned CI actions
Steals secrets at install/build time
Framework n-days
React2Shell-class RCE, Next.js middleware bypass, n8n Ni8mare-class
Runs code on your server, unauthenticated
Domains
Dangling DNS, weak TLS, missing SPF/DMARC
Hijacks a subdomain, sends mail as you, receives AI exfiltration
Modules
1. Attack surface map. Crawl with a real browser (Playwright). Collect subdomains, routes, API calls, JS files, source maps, storage URLs, AI chat endpoints, MCP endpoints, automation panels and third-party calls. Fingerprint framework, data layer, auth, payments, hosting. Every later module reads from this map.
2. Secrets and exposed files. Scan bundles, responses, public files and (Connected mode) git history, starting from Gitleaks/TruffleHog rules. Label every hit: public by design, restricted, or secret. A Supabase publishable/anon key alone is not a finding. Judge keys by capability, not prefix. Detect both Supabase key formats, AI provider and gateway keys, MCP/agent configs including execution hooks, .env, backups and dumps. Key validation is opt-in and uses one harmless metadata call. Store a masked value and a hash, never the raw secret.
3. Data access (adapter per backend, Supabase first). Check RLS and explicit grants together, RPC/security definer functions, views, Edge Function authorization (the platform verify_jwt check does not authenticate the new API keys — handler logic must), Realtime channels and storage. From outside, prove exposure with the row-count header; request at most one row and mask it. With an optional read-only connection, read pg_policies and grants to find unsafe write rules without writing. Then Firebase rules/storage, then generic PostgREST/Hasura/GraphQL/Mongo adapters.
4. Two-account permission test. The owner creates users A and B in a test environment. Record A's requests, replay them as B and logged out, diff the results. Swap object IDs, inject extra fields (role, plan, price), call admin routes, try GraphQL alias/batch variants. Covers broken object- and function-level authorization on any backend.
5. Login and session checks. Cookie flags, JWT lifetime and algorithm handling, logout that ends the session server-side, password reset, OAuth redirect/state rules, account enumeration, rate limits.
6. AI and agent checks. AI endpoints that answer without login or have no per-user spend/rate cap (denial-of-wallet). Prompt injection with a harmless planted marker the scanner looks for in output and actions. Retrieval that returns user A's documents to user B. System-context leakage. Model output rendered as raw HTML or auto-loaded remote images (the exfiltration channel). MCP servers: unauthenticated tool listing, write/exec tools, OAuth flaws including dynamic client registration, tool-description poisoning surface. Map results to the OWASP LLM Top 10 2026 and Agentic Top 10 2026 (ASI01–ASI10).
7. Framework and dependency n-days. Fingerprint plus lockfile matching against OSV.dev and CISA KEV: React2Shell-class RSC RCE, the Next.js middleware/proxy bypass family, n8n-class automation flaws, vulnerable packages. Safe version probes only — never fire a real exploit. Flag apps that protect pages only in middleware. Rescan when new advisories land; the patch-to-exploit window is now days.
8. Code and supply chain (GitHub connection). Lockfiles vs OSV; new or changed install scripts (the Shai-Hulud preinstall pattern); unpinned GitHub Actions; secrets in git history; agent config files and execution hooks; unexpected MCP configs.
9. Third-party integrations and data egress. List every vendor that receives data (analytics, session replay, support, chat, error tracking) and what PII, IDs or tokens leave to each. Where the owner connects accounts, audit OAuth connected-app scopes, stale grants and over-broad tokens. This is the Drift/Gainsight and Discord/Mixpanel pattern.
10. Business flows. Webhook signature checks, server-side price checks, replayed payments, reused coupons, race conditions on balances/credits, OTP brute force. Run only against test payment keys.
11. Configuration, DNS and TLS. CORS, CSP, security headers, debug pages, verbose errors, certificates, dangling DNS (including domains on AI egress allowlists — ForcedLeak), SPF/DMARC. Keep these low in the report unless harm is shown.
12. Monitoring and retest. Scheduled rescans, alerts when a new CVE/KEV entry matches the app's fingerprint, one-click retest of any finding, and a diff report against the last scan.
Scan modes
Mode
Needs
Finds
Quick
URL and consent
What any browser already receives: bundles, headers, source maps, public keys
Verified
Proof of domain ownership (DNS record or file)
Database, storage, API and AI endpoint tests
Logged in
Two test accounts
Cross-user and role bugs
Connected
Read-only GitHub / data-layer access
Policies, dependencies, git history, integration scopes
Monitor
Verified domain + schedule
New CVEs, regressions, retests
Findings and severity
Severity
Meaning
Critical
No account needed: read private data, change data, run code, use a secret key, or spend money without limit
High
Any signed-up user can reach another user's data or gain rights
Medium
Needs a victim's action or a second weakness
Low
Hardening gap with no shown harm
Every finding gets: a confidence label (Confirmed, Likely, Check manually), the masked request and response, the affected data, the fix, a prompt the user can paste into their AI coding tool, and a retest button.
Examples:
Critical, Confirmed. GET /rest/v1/orders?limit=1 with the publishable key returns a customer email (masked). Fix: enable RLS and allow each user to read only their own rows.
Critical, Confirmed. POST /api/chat answers 50 requests with no session and no per-user cap; the provider key bills the owner. Fix: require auth, add a per-user quota and a provider-side spend limit.
Rules for the scanner itself
Run active tests only on verified domains, with consent.
Never delete or change real data. No load or denial-of-service tests.
Never store raw secrets or personal data. Keep a masked value and a hash.
Block scans of private IP ranges and cloud metadata addresses, including after redirects and DNS rebinding, so nobody turns your scanner against your own servers.
Treat page content as hostile if an AI model reads it. A scanned site can plant instructions for your scanner; page text must never trigger scanner tool calls.
Cap request rates per target.
Business-flow tests use test payment keys only.
Keep an audit log: who scanned what, when, and with which permission.