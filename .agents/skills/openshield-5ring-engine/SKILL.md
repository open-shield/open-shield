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

OpenShield executes **inside the application boundary** in `< 0.1 ms` (`O(1)` lock-free bounded memory, zero external DB/Redis on the hot path) with strict functional parity across Java 21+ (`openshield-core` + `openshield-spring-boot-starter`) and TypeScript (`@open-shield/nextjs`).

For the full Java <-> TypeScript file mapping, `BlockReason` catalog, and ring-by-ring parameter defaults, see [references/parity-and-rings-matrix.md](./references/parity-and-rings-matrix.md).

---

## 1. Core Invariants Across Rings 1–4

1. **Bounded Memory (`BoundedTtlStore`)**:
   - Every in-memory counter/map (`SlidingWindowCounter`, `TokenBucketStore`, `QuarantineRegistry`, `RevokedSessionStore`, `DistinctResourceTracker`, `BolaGuard`) MUST enforce hard max-capacity eviction + lazy TTL cleanup to defeat OOM map-flood attacks.
2. **Ring 1 — Pre-Auth Perimeter & Double-Decoded Traversal**:
   - Runs **before** authentication/SSR (`OpenShieldFilter` in Spring; `wrapProxy` in Next.js).
   - Double-URL-decodes paths (`%252e%252e` -> `..`) before matching honeypots (`/.env`, `/.git/*`, `/wp-login.php`, `/actuator/heapdump`, `*.sql`) and traversal traps.
   - Progressive auto-quarantine escalates `4x` on repeated enumeration (`401/403/404` thresholds).
3. **Ring 2 — Shared-Wi-Fi NAT Immunity & Surgical Session DLP**:
   - `ActorTier.TRUSTED` (e.g., `ROLE_DOCTOR`, `ROLE_ADMIN`) bypasses IP-level quarantines so clinics/hospitals/offices behind shared NAT never suffer collateral lockouts.
   - When a `TRUSTED` actor exceeds `DistinctResourceTracker` exfiltration thresholds (`maxDistinctResources` in `windowSeconds`), `TrustedQuotaBehavior.REVOKE_SESSION_AND_ALERT` revokes **only** that stolen `sessionFingerprint` (`HTTP 401 SESSION_REVOKED`) and triggers `CompromisedSessionHandler`.
4. **Ring 2B — BOLA / IDOR Armor (`BolaGuard` & `OpaqueIdSigner`)**:
   - **Declarative ownership**: `@ShieldOwnedResource` + `ResourceOwnershipResolver` (Spring) / `createBolaGuard` (Next.js); `stealthNotFound = true` returns `404` instead of `403` to prevent existence oracle leaks.
   - **Zero-code behavioral probe detector**: Tracks distinct denied (`403`/`404`) resource probes per session and escalates to `401 SESSION_REVOKED` after `maxDeniedResponseProbes`.
   - **`OpaqueIdSigner`**: `oid1.<base64url>.<hmac>` binds resource handles cryptographically to `(actorId, resourceType, resourceId)` in `O(1)` without DB lookups.
5. **Ring 3 — Zero-CAPTCHA Form & Browser Armor**:
   - `FormShield` combines hidden decoy fields + HMAC-SHA256 render-timing tokens (`ost1.<ts>.<mac>`, min human fill delay + max replay TTL) with zero third-party tracking CAPTCHAs (GDPR Art. 25).
   - Blocks offensive scanner User-Agents (`sqlmap`, `nikto`, `nuclei`, `zgrab`, `gobuster`) and cross-site `Sec-Fetch-Site: cross-site` state-mutating requests unless origin is explicitly allowlisted.
6. **Ring 4 — Bidirectional AI Pipeline & Denial-of-Wallet**:
   - **Inbound (`AiPromptShield` + `AiRagSanitizer`)**: Strips invisible Unicode Tag characters (`U+E0000..U+E007F` ASCII smuggling), detects EN/IT jailbreaks & special-token breakouts, sanitizes untrusted RAG chunks, and wraps untrusted context in Spotlighting delimiters.
   - **Outbound (`AiOutputRedactor` + `AiCanaryGuard`)**: Redacts leaked PII/secrets across both full responses and chunked SSE streams (sliding overlap buffer across chunk boundaries!) and halts exfiltration immediately if an injected canary token (`AiCanaryGuard`) appears in model output.
   - **Budget (`AiWalletShield`)**: Atomic micro-currency (`1 EUR/USD = 1_000_000 micros`) per-actor and global daily circuit breakers.

---

## 2. Critical Pitfalls

- **X-Forwarded-For Spoofing**: Always default to `RIGHTMOST_FORWARDED_FOR` (or `REMOTE_ADDR`)—never trust the leftmost `X-Forwarded-For` header supplied by the client.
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
