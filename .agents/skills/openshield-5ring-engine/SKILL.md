---
name: openshield-5ring-engine
description: >-
  Guide to OpenShield Rings 1–4 runtime defenses: Perimeter Deception & Burst
  (Ring 1), Token-Bucket NAT Immunity & Stolen-Session DLP (Ring 2), BOLA/IDOR
  & OpaqueIdSigner (Ring 2B), Zero-CAPTCHA Form/Browser Armor (Ring 3), and
  Bidirectional AI & Wallet Shield (Ring 4). Use whenever modifying
  ShieldEngine, BOLA, FormShield, AI shields, Spring interceptors/filters, or
  @open-shield/nextjs runtime guards.
---

# OpenShield Rings 1–4 Runtime Defense & Parity Guide

OpenShield executes **inside the application boundary** in `< 0.1 ms` (bounded memory, amortized `O(1)` hot path with zero external DB/Redis) with strict functional parity across Java 21+ (`openshield-core` + `openshield-spring-boot-starter`) and TypeScript (`@open-shield/nextjs`), verified by shared cross-language conformance vectors (`spec/conformance-vectors.json`).

For the full Java <-> TypeScript file mapping, `BlockReason` catalog, and ring-by-ring parameter defaults, see [references/parity-and-rings-matrix.md](./references/parity-and-rings-matrix.md).

---

## 1. Core Invariants Across Rings 1–4

1. **Bounded Memory (`BoundedTtlStore` & Input Ceilings)**:
   - Every in-memory counter/map (`SlidingWindowCounter`, `TokenBucketStore`, `QuarantineRegistry`, `RevokedSessionStore`, `DistinctResourceTracker`, `BolaGuard`, `AiWalletShield`) MUST enforce strict capacity bounds (`map.size() <= maxEntries` via atomic slot reservation + lock-free existing-key fast path in Java; FIFO bounded eviction in TS), `256`-char collision-resistant SHA-256 key bounding (`PrivacyIpHasher.boundKey` / `boundStoreKey` everywhere including `aiShield.ts` & `bolaShield.ts`), and a `4096`-char `rawPath` ceiling (`excessive-path-length`). All counters and budgets are strictly **per-instance in-memory** (`< 0.1 ms`, zero hot-path Redis/DB).
2. **Ring 1 — Pre-Auth Perimeter, Trusted Proxy CIDRs & Double-Decoded Traversal**:
   - Runs **before** authentication/SSR (`OpenShieldFilter` in Spring; `wrapProxy` in Next.js) and drops revoked `sfp_<32hex>` Bearer fingerprints (`128`-bit NIST SP 800-107 SHA-256, `8 KiB` header cap).
   - `ClientIpResolver` / `resolveTrustedClientIp` parses IPv4/IPv6 literals in binary with **zero DNS lookups**, strips `:port` and zone IDs, canonicalizes IPv6 per **RFC 5952 §4** and `::ffff:IPv4` -> IPv4, fails closed on unparseable direct peers (and on `null` peers in Java Servlet or TS `requireTrustedPeer: true`), rejects forwarding headers from untrusted public peers, and peels `trustedProxies` CIDRs right-to-left up to `maxTrustedProxyHops`.
   - Double-URL-decodes paths (`%252e%252e` -> `..`) before matching honeypots (`/.env`, `/.git/*`, `/wp-login.php`, `/actuator/heapdump`, `*.sql`) and traversal traps.
   - Progressive auto-quarantine escalates `4x` on repeated enumeration (`401/403/404` thresholds).
3. **Ring 2 — Shared-Wi-Fi NAT Immunity & Surgical Session DLP**:
   - `ActorTier.TRUSTED` (e.g., `ROLE_DOCTOR`, `ROLE_ADMIN`) bypasses IP-level quarantines (`OpenShieldQuotaInterceptor` in Spring; `wrapRouteHandler` with `deferIpQuarantineToPostAuth: true` in Next.js) so clinics/hospitals/offices behind shared NAT never suffer collateral lockouts.
   - When a `TRUSTED` actor exceeds `DistinctResourceTracker` exfiltration thresholds (`maxDistinctResources` in `windowSeconds`), `TrustedQuotaBehavior.REVOKE_SESSION_AND_ALERT` revokes **only** that stolen `sessionFingerprint` (`HTTP 401 SESSION_REVOKED`) and triggers `CompromisedSessionHandler`.
4. **Ring 2B — BOLA / IDOR Armor (`BolaGuard` & `OpaqueIdSigner`)**:
   - **Declarative ownership**: `@ShieldOwnedResource` + `ResourceOwnershipResolver` (Spring) / `createBolaGuard` + `wrapRouteHandler` (Next.js); `stealthNotFound = true` returns `404` instead of `403` to prevent existence oracle leaks, and threshold breaches MUST invoke `engine.revokeSessionOnViolation(...)` so the token is fenced across all routes.
   - **Zero-code behavioral probe detector**: Tracks distinct denied (`403`/`404`) resource probes per session via `DistinctResourceTracker` and escalates to `401 SESSION_REVOKED` after `maxDeniedResponseProbes`.
   - **`OpaqueIdSigner`**: `oid1.<base64url>.<hmac>` binds resource handles cryptographically to `(actorId, resourceType, resourceId)` in `O(1)` without DB lookups.
5. **Ring 3 — Zero-CAPTCHA Form & Browser Armor**:
   - `FormShield` combines hidden decoy fields + 128-bit `HMAC-SHA256` render-timing tokens (`ost1.<ts>.<32hex>`, byte-for-byte identical across Java and TypeScript, 256-bit CSPRNG secret when unconfigured—never static fallback strings).
   - Blocks offensive scanner User-Agents (`sqlmap`, `nikto`, `nuclei`, `zgrab`, `gobuster`, `havij`) and cross-site `Sec-Fetch-Site: cross-site` state-mutating requests unless origin is explicitly allowlisted.
6. **Ring 4 — Bidirectional AI Pipeline & Denial-of-Wallet**:
   - **Inbound (`AiPromptShield` + `AiRagSanitizer`)**: Strips invisible Unicode Tag characters (`U+E0000..U+E007F` ASCII smuggling), detects EN/IT jailbreaks & special-token breakouts, sanitizes untrusted RAG chunks, and wraps untrusted context in Spotlighting delimiters.
   - **Outbound (`AiOutputRedactor` + `AiCanaryGuard`)**: Redacts leaked PII/secrets across both full responses and chunked SSE streams (sliding overlap buffer across chunk boundaries!) and halts exfiltration immediately if an injected canary token (`AiCanaryGuard`) appears in model output.
   - **Budget (`AiWalletShield`)**: Atomic micro-currency (`1 EUR/USD = 1_000_000 micros`) per-actor and global daily circuit breakers with unique `reservationId` handles (`RESERVED -> SETTLED | RELEASED`, 30-min default TTL), atomic `settleReservation` / `releaseReservation` idempotency, and `GlobalDayState` UTC midnight isolation.

---

## 2. Critical Pitfalls

- **X-Forwarded-For & Proxy Trust**: Never invoke `InetAddress.getByName` (DNS DoS risk), always canonicalize IPv6 per RFC 5952 §4 and `::ffff:IPv4`, fail closed on invalid peers (Java fails closed on `null` too; TS allows `null` only for Edge Fetch API unless `requireTrustedPeer: true`), and document explicit `trustedProxies` CIDRs in multi-tenant VPC/Kubernetes clusters.
- **No Plain `.slice()` Key Truncation**: Never truncate `actorId`/`resourceId` with `.slice(0, N)` before store lookup (prefix collision risk); always use `PrivacyIpHasher.boundKey()` / `boundStoreKey()`.
- **Idempotent AI Wallet Settlements**: Always reconcile LLM usage via `settleReservation(reservationId, ...)` or `releaseReservation(reservationId)` (never rely on deprecated `settleActualUsage`), so duplicate callbacks/retries or cross-midnight finishes cannot double-refund or corrupt next-day totals.
- **No Predictable Crypto Fallbacks & Regex Optional-Tail Traps**: Never fall back to static strings when a secret seed is omitted (use 256-bit CSPRNG), and never leave all post-verb groups optional (`?`) in prompt/RAG regexes (causes false positives on natural prose like Italian *"dimentica "* / *"ignora "*).
- **SSE Chunk Boundary Splits**: When modifying `AiOutputRedactor` or `aiPipeline.ts` streaming redaction, always keep the trailing lookbehind buffer so PII/canary tokens split across two SSE chunks cannot slip through.
- **Observe vs Enforce**: In `OBSERVE` mode, threats (including remote Sentinel `quarantinedActorHashes` and `temporaryRouteRules` -> `SENTINEL_ROUTE_THROTTLE`) MUST record metrics and emit `SecurityEvent` (`enforced = false`) without blocking the request or revoking sessions.
- **Sentinel Protected Routes & `TRUSTED` NAT Immunity**: Dynamic `temporaryRouteRules` MUST never throttle `/`, `/health`, `/actuator*`, `/_next*`, `*/webhooks/*`, or `/api/v1/sync`, and `ActorTier.TRUSTED` MUST always bypass both `quarantinedActorHashes` and `temporaryRouteRules`.
- **BOLA `ResourceOwnershipResolver` & Identity-Bridge Pitfall**: `OpenShieldQuotaInterceptor` passes `principal.getName()` (e.g. OIDC/Supabase JWT `sub`) as `actorId`, and may run before app-specific tenant/workspace interceptors. In apps where pre-registered/bridged users have a domain owner PK different from their Auth `sub`, `ResourceOwnershipResolver` MUST resolve the canonical workspace/owner ID (request attribute → JWT claim → DB email/sub bridge) before checking ownership; otherwise false `404`/`403` responses will cascade into Ring 2B's `401 SESSION_REVOKED` probe detector.

---

## 3. Verification

```powershell
# Java Rings 1-4 + Spring Boot integration suite
mvn -B -ntp -Dtest=ShieldEngineTest,BolaIdorTest,Modules3And4Test,AiBidirectionalPipelineTest,OpenShieldSpringIntegrationTest test

# Next.js parity test suite
Push-Location packages/nextjs; npm test; Pop-Location
```
