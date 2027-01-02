# OpenShield Progressive Knowledge & Engineering Log

Append-only chronological ledger of architectural decisions, cross-runtime parity invariants, and non-trivial bug root causes.
Whenever a permanent rule emerges here, promote a 1–2 line guardrail to the owning skill under `.agents/skills/`.

---

## 2027-01-02 — Strict Concurrency Bounds, Idempotent AI Wallet, RFC 5952 IPv6 & Bidirectional Sync Signing (`v1.2.0`)
- **Context**: Post-`v1.1.0` static technical review identified subtle concurrency, idempotency, canonicalization, and protocol-hardening gaps: `BoundedTtlStore` Java allowing temporary capacity overshoot when concurrent threads skipped `evictToCapacity`, non-idempotent `AiWalletShield.settleActualUsage` (plus cross-midnight delta bleed and rollover rollback races), non-canonical IPv6 text formatting (`s.toLowerCase()`), permissive fallback when `directPeerIp` was unparseable, plain `.slice(0, 256)` actor truncation in TS `aiShield.ts`/`bolaShield.ts`, and unsigned Control Plane `/api/v1/sync` responses.
- **Decisions**:
  1. Rebuilt `BoundedTtlStore` Java with `AtomicInteger reservedSlots` + lock-free `computeIfPresent` fast path + dedicated `ReentrantLock` eviction outside CHM bin locks (`map.size() <= maxEntries` proven under 24-thread flood stress tests, zero deadlocks) and added low-cardinality `EngineHealthMetrics` counters.
  2. Upgraded `AiWalletShield` (Java + TS) with unique `reservationId` handles (`RESERVED -> SETTLED | RELEASED`, 30-min default TTL), atomic `settleReservation` / `releaseReservation` (keeping legacy `settleActualUsage` `@Deprecated`), and `AtomicReference<GlobalDayState>` so UTC midnight rollovers and cross-midnight settlements never corrupt next-day budgets.
  3. Added RFC 5952 §4 canonical IPv6 serialization (`formatIpv6Canonical`) across Java and TS, made Java `ClientIpResolver` fail-closed on `null`/unparseable peers (and TS fail-closed on malformed peers + opt-in `requireTrustedPeer` while preserving Next.js Edge Fetch API), and switched `aiShield.ts` & `bolaShield.ts` to SHA-256-suffixed `boundStoreKey`.
  4. Added HMAC-SHA256 Control Plane response signing (`X-OpenShield-Response-Timestamp` / `X-OpenShield-Response-Signature`), `projectId` tenant binding, pre-mutation `RemoteFleetPolicy` IP validation, `requireSignedResponses` config knob, and shared `spec/conformance-vectors.json` verified identically by JUnit 5 and Vitest.
- **Invariants**: Document performance accurately as *bounded-memory, amortized `O(1)` hot-path (`< 0.1 ms`)*; never truncate untrusted keys without hash disambiguation; always verify signed Control Plane responses whenever headers are present.

## 2027-01-02 — Idempotent & Retry-Hardened Multi-Registry Release Workflow (`v1.1.0` CI Fix)
- **Context**: During the `v1.1.0` tag workflow (`run 53311401581`), GitHub Packages, Maven Central, and `npmjs.org` (`@open-shield/nextjs@1.1.0`) all published cleanly, but the final `gh release create v1.1.0 *` call hit a transient GitHub REST API `HTTP 500` when creating the release and uploading 8 binaries simultaneously. Additionally, a naive workflow rerun would have collided with already-published Maven/npm `1.1.0` versions (`409` / `403`).
- **Decision**: Upgraded `actions/setup-java` to `v5`, decoupled `gh release create --verify-tag` (metadata only) from `gh release upload * --clobber` with a 4-attempt exponential backoff loop, added `workflow_dispatch` `release_tag` repair support, and made both Maven (`409 Conflict` check) and npm (`npm view` pre-check) steps idempotent on job reruns.

## 2027-01-02 — P0/P1 Security Hardening, Zero-DNS Proxy CIDR Trust & Full Java/TS Cryptographic Parity (`v1.1.0`)
- **Context**: Comparative security audit across `openshield-core`, `openshield-spring-boot-starter`, `@open-shield/nextjs`, and `openshield-cloud` identified TypeScript parity gaps (`bolaShield.ts` returning `401` without fencing `sessionFingerprint` in `ShieldEngine.revokedSessions` and using unbounded `Set`s; `formShield.ts` falling back to static `"openshield-ephemeral-seed"` with a non-HMAC digest; `aiShield.ts` using an unbounded `Map`; `controlPlane.ts` omitting `gapFindings` posture deductions), a cross-SDK session fingerprint length mismatch (`24` vs `16` hex), an overly permissive optional-tail Italian RAG regex (`rag-it-instruction-override`), and lack of trusted-proxy CIDR peeling / `:port` stripping.
- **Decisions**:
  1. Exposed `ShieldEngine.revokeSessionOnViolation` in TypeScript and migrated `createBolaGuard` (`bolaShield.ts`) and `createAiWalletShield` (`aiShield.ts`) to `DistinctResourceTracker` and `BoundedTtlStore` with `256`-char collision-resistant key bounding and a `4096`-char `rawPath` ceiling.
  2. Standardized session token fingerprints (`PrivacyIpHasher.fingerprintToken` / `fingerprintToken`) to **128-bit NIST SP 800-107 SHA-256 (`sfp_<32hex>`)** with an `8 KiB` token cap, and aligned `createFormShield` (`formShield.ts`) to 256-bit CSPRNG + 128-bit `HMAC-SHA256` (`ost1.<ts>.<32hex>`) byte-for-byte compatible with Java `FormShield`.
  3. Added zero-DNS binary literal IPv4/IPv6 validation, `:port` stripping, `::ffff:IPv4` canonicalization, Cloudflare/RFC 1918 CIDR peer trust verification, and right-to-left `maxTrustedProxyHops` peeling (`ClientIpResolver.java` + `resolveTrustedClientIp`).
  4. Removed `"openshield-unsigned-local"` fallback from `ControlPlaneSyncClient` and `controlPlane.ts`, enforced explicit `hmacSecret` + `https://` (or loopback/`allowInsecureHttp`), aligned `controlPlane.ts` ASPM gap posture scoring, fixed `rag-it-instruction-override` false positives on Italian clinical/business prose, and added Next.js `wrapRouteHandler` post-auth wrapper.
- **Invariants**: Never use predictable fallback secrets; never call DNS-resolving IP parsers on untrusted headers; keep all hot-path counters/wallets strictly per-instance in-memory (`< 0.1 ms`, zero external DB/Redis).

## 2027-01-01 — Runtime Version Fingerprinting in Heartbeats (`v1.0.1`)
- **Context**: Cloud AI Threat Intelligence (CISA KEV) needed exact framework/container versions to avoid raising false-positive `PARTIAL` warnings on CVEs already patched in newer runtimes (e.g. Spring Boot 4.1.1 / Tomcat 11.x).
- **Decision**: Enriched heartbeat `runtime` field with zero-dependency runtime details (`java-spring-boot (Spring Boot X; Apache Tomcat/Y; Java Z)` via reflection in `ControlPlaneManager.java` and `nextjs-typescript (Node X; runtime)` in `packages/nextjs/src/controlPlane.ts`). Changed Maven Central `waitUntil` to `validated` for faster CI releases.

## 2027-01-01 — OpenShield v1.0.0 GA & Maven Central Namespace (`cloud.openshield`)
- **Context**: `openshield.io` is unavailable for DNS TXT verification on Sonatype Central Portal, while `openshield.cloud` is available and matches the **OpenShield Cloud** brand.
- **Decision**: Migrated Maven coordinates (`<groupId>`) from `io.openshield` to `cloud.openshield` while preserving Java package names (`io.openshield.*`) for 100% source/import compatibility. Added a dedicated `central` Maven profile (`maven-gpg-plugin:3.2.7` + `central-publishing-maven-plugin:0.12.0`, `autoPublish=true`) and conditional Maven Central publish step in `.github/workflows/release-sdk.yml`.
- **Invariant**: Keep `release` (sources + javadoc, no GPG required) and `central` (GPG + Central Portal) as separate profiles so local `mvn -Prelease clean verify` and GitHub Packages deploys work without local GPG keys.

## 2027-01-01 — Ring 6 Sentinel Live Streaming Surgical Directives & Fleet Privacy Seed (`v0.9.0`)
- **Context**: Multi-instance deployments needed real-time cross-pod mitigation from `openshield-cloud` (`OpenShield Sentinel` EU AI SOC) without ever exporting raw client IPs or blocking request threads.
- **Decision**: Added deterministic Zero-PII fleet seed derivation (`SHA-256("openshield-fleet-privacy-v1:" + hmacSecret)` first 16 bytes hex, byte-for-byte identical across Java and TypeScript), `quarantinedActorHashes` (with `00:00 UTC` previous-day hash continuity check), `temporaryRouteRules` (`BlockReason.SENTINEL_ROUTE_THROTTLE` `HTTP 429` reusing `TokenBucketStore`), `~1s` debounced out-of-band anomaly fast-flush, and Cloud-adaptive `recommendedSyncSeconds`.
- **Invariants**: (1) `ActorTier.TRUSTED` always bypasses remote Sentinel actor quarantines and temporary route throttles; (2) `/`, `/health`, `/actuator*`, `/_next*`, `*/webhooks/*`, and `/api/v1/sync` are hard-excluded from dynamic route throttling; (3) `syncSentinelDirectives` reconciles declaratively so 1-Click Rollback in Console immediately clears removed directives across all pods.

## 2026-12-30 — Progressive Knowledge Architecture & Automated Drift Gate (`v0.8.1`)
- **Context**: Rapid SDK releases (`v0.5.0` -> `v0.8.1`) caused README/PUBLISHING version snippets (`0.6.0`/`0.7.1`) and scope references (`@openshield/nextjs` vs `@open-shield/nextjs`) to lag behind code.
- **Decision**: Introduced a 3-tier progressive knowledge hierarchy (`AGENTS.md` -> `.agents/skills/*/SKILL.md` + `references/` -> `docs/*` & public READMEs) backed by `.agents/scripts/verify-knowledge-sync.mjs` and an automatic Antigravity `Stop` lifecycle hook (`.agents/hooks.json`).
- **Invariant**: All 6 SDK version touchpoints (`pom.xml`, child POMs, `ControlPlaneManager.java`, `packages/nextjs/package.json`, `controlPlane.ts`) and quickstart version snippets must match on every commit.

## v0.8.1 — ASPM Exact Segment Matching & Sync Route Exclusion
- **Context**: Substring entity matching in `AttackSurfaceAdvisor` could false-positive on unrelated words containing entity substrings or internal `/api/sync/` endpoints.
- **Invariant**: Always split route patterns into exact static segments (ignoring `{param}` / `[param]` placeholders) before checking `SENSITIVE_ENTITY_SEGMENTS`, and skip `/error`, `/actuator`, `/webhooks/`, and `/api/sync/`.

## v0.8.0 — Module 5B Runtime Attack Surface & Security Gap Advisor (ASPM)
- **Decision**: Added `AttackSurfaceAdvisor` (Java) + `SpringAttackSurfaceScanner` (Spring Boot) and `analyzeAttackSurface` (Next.js) to cross-reference live endpoints against active `ShieldConfig`, reporting `gapFindings` in `ControlPlaneManager` heartbeats to `openshield-cloud`.

## v0.7.1 / v0.7.2 — Canonical GitHub Org & npm Scope (`@open-shield/nextjs`)
- **Invariant**: Canonical GitHub repository is `open-shield/open-shield` and canonical public npm package is `@open-shield/nextjs` (published with OIDC SLSA provenance). Never reintroduce unscoped-hyphen `@openshield/nextjs` in docs.

## v0.7.0 — Ring 4 Bidirectional AI Pipeline (Streaming PII Redaction, RAG & Canary)
- **Decision**: Added `AiBidirectionalPipeline`, `AiOutputRedactor`, `AiRagSanitizer`, and `AiCanaryGuard` in both Java and Next.js.
- **Invariant**: Streaming SSE output redaction must maintain a sliding lookbehind overlap buffer across chunk boundaries so split emails/IBANs/tax-codes/canary tokens never leak across two chunks.

## v0.6.0 — Ring 2B BOLA / IDOR Runtime Armor
- **Decision**: Added declarative ownership verification (`@ShieldOwnedResource` + `ResourceOwnershipResolver` / `createBolaGuard`), `OpaqueIdSigner` (`oid1.<b64>.<hmac>` actor-bound handles), and a zero-code `403/404` distinct-resource probe detector escalating to `401 SESSION_REVOKED`.

## v0.5.0 — Ring 5 Bidirectional HMAC-SHA256 Cloud Fleet Policy Sync
- **Decision**: Added `ControlPlaneSyncClient` (`X-OpenShield-Signature: sha256=<hex>` over `<epochSec>.<rawJson>`) and monotonic `RemoteFleetPolicy` hot-swaps (`mode`, `underAttackLockdown`, `allowlistedIps`, `quarantinedIps`, `pardonedActorHashes`).
