# OpenShield Architecture & Cross-Repo Contracts (`v1.2.0`)

Living technical reference for the **OpenShield** Open-Core Data Plane (`open-shield`) and its bidirectional runtime interface with the **OpenShield Cloud** Commercial Control Plane (`../openshield-cloud`).

---

## 1. System Topology

```text
┌────────────────────────────────────────────────────────────────────────────┐
│ Customer Application Boundary (< 0.1 ms In-Process Hot Path, Zero DB/Net) │
│                                                                            │
│  Spring Boot 3/4 (io.openshield)         Next.js 15/16 (@open-shield/nextjs)│
│  ├── OpenShieldFilter (Ring 1 & 3)       ├── wrapProxy() (Ring 1 & 3)       │
│  ├── OpenShieldQuotaInterceptor (2/2B)   ├── wrapRouteHandler / BolaGuard   │
│  ├── AiBidirectionalPipeline (Ring 4)    ├── createAiBidirectionalPipeline │
│  └── ControlPlaneManager + ASPM (5/5B)   └── createControlPlaneManager     │
└──────────────────────────┬─────────────────────────────────┬───────────────┘
                           │ Out-of-Band Every 30s           │
                           │ HMAC-SHA256 Zero-PII Heartbeat  │
                           ▼                                 ▼
┌────────────────────────────────────────────────────────────────────────────┐
│ OpenShield Cloud Control Plane (../openshield-cloud · Next.js 16 + KV)     │
│  ├── POST /api/v1/sync        (HMAC verification, ±300s replay, policy out)│
│  ├── /console                 (Operator + osc_portal_* Tenant Governance)  │
│  ├── /console?demo=1          (24/7 Isolated Sales Sandbox)                │
│  └── / & /docs                (Bilingual IT/EN Landing & Developer Guide)  │
└────────────────────────────────────────────────────────────────────────────┘
```

---

## 2. Defense Rings Summary (`v1.2.0`)

| Ring | Module | Core Primitives | Guarantees |
| :--- | :--- | :--- | :--- |
| **Ring 1** | Perimeter Deception & Burst | `HoneypotMatcher`, `SlidingWindowCounter`, `QuarantineRegistry`, `BoundedTtlStore` | Double-decoded `%252e%252e` traversal armor, honeypot traps (`/.env`, `/.git`), `4x` progressive enumeration quarantine, bounded RAM. |
| **Ring 2** | Quotas, NAT Immunity & DLP | `TokenBucketStore`, `DistinctResourceTracker`, `RevokedSessionStore` | `ActorTier.TRUSTED` immunity on shared corporate/hospital Wi-Fi; surgical `401 SESSION_REVOKED` (`sfp_*`) on mass record scraping. |
| **Ring 2B** | BOLA / IDOR Runtime Armor | `BolaGuard`, `OpaqueIdSigner`, `@ShieldOwnedResource` | Pre-controller ownership check (`stealthNotFound`), actor-bound `oid1.*` opaque handles, zero-code `403/404` probe detector. |
| **Ring 3** | Zero-CAPTCHA Form & Browser | `FormShield`, `BrowserSignalInspector` | Decoy fields + HMAC timing tokens (`ost1.<ts>.<mac>`), offensive scanner UA trap (`sqlmap`, `nuclei`, `nikto`), W3C `Sec-Fetch-Site` guard. |
| **Ring 4** | Bidirectional AI & Wallet | `AiPromptShield`, `AiRagSanitizer`, `AiOutputRedactor`, `AiCanaryGuard`, `AiWalletShield` | `U+E0000` ASCII smuggling stripper, EN/IT jailbreak & RAG sanitizer, Spotlighting, streaming SSE PII redactor, canary leak detector, micro-currency daily cap. |
| **Ring 5 & 5B** | Control Plane, ASPM & GDPR Vault | `ControlPlaneManager`, `ControlPlaneSyncClient`, `AttackSurfaceAdvisor` | Live `OBSERVE <-> ENFORCE` & Under-Attack Lockdown hot-swap, live route ASPM gap findings, SHA-256 GDPR Art. 32 / NIS2 audit attestation. |
| **Ring 6** | Sentinel Live AI Surgical Defense | `deriveFleetPrivacySeed`, `quarantinedActorHashes`, `temporaryRouteRules` | `~1s` out-of-band anomaly micro-flush, cross-replica Zero-PII `act_<16hex>` quarantine (with `00:00 UTC` rollover continuity), TTL-bounded surgical route throttles (`SENTINEL_ROUTE_THROTTLE`), and 1-Click Rollback reconciliation. |

---

## 3. Data-Plane <-> Control-Plane Contract Invariants

1. **Zero-PII Gate**: Every actor identifier leaving the SDK (`recentEvents[].actorHash`) or accepted by `openshield-cloud` MUST conform to `^act_[0-9a-f]{16}$` (daily-salted SHA-256). Query parameters and fragments are stripped from `sanitizedPath`.
2. **Idempotent Monotonic Policy Sync**: `RemoteFleetPolicy.policyVersion` is strictly monotonic per tenant project. SDK instances only apply `desiredPolicy` when `policyVersion > appliedPolicyVersion`.
3. **ASPM Exact-Segment Rule**: `AttackSurfaceAdvisor` matches sensitive entities (`patient(s)`, `invoice(s)`, `file(s)`, `document(s)`, `record(s)`, etc.) by exact path segment and skips internal/webhook/sync prefixes (`/error`, `/actuator`, `/webhooks/`, `/api/sync/`).
4. **Fleet-Consistent Zero-PII Seed & Surgical Guardrails (`v0.9.0`)**: When `controlPlane.hmacSecret` is configured and no custom `privacySaltSeed` is supplied, all instances derive `SHA-256("openshield-fleet-privacy-v1:" + hmacSecret)` (`32` hex chars) so `act_<16hex>` correlates across pods without sharing raw IPs. `ShieldEngine` hard-protects `/`, `/health`, `/actuator*`, `/_next*`, `*/webhooks/*`, and `/api/v1/sync` from dynamic route throttles and preserves `ActorTier.TRUSTED` NAT immunity.
5. **Cryptographic Sync Guards, 128-Bit Tokens & Per-Instance Isolation (`v1.1.0`)**: Remote Control Plane sync requires an explicit non-blank `hmacSecret`/`syncSecret` (no predictable fallback secrets) and `https://` transport (cleartext `http://` is restricted to `localhost`/`127.0.0.1`/`[::1]` unless `allowInsecureHttp` is explicitly set). Session token fingerprints (`sfp_<32hex>`) and `FormShield` timing MACs (`ost1.<ts>.<32hex>`) are 128-bit byte-for-byte identical across Java and TypeScript. Rate limits, quarantines, and `AiWalletShield` daily budgets execute in bounded per-instance RAM (`BoundedTtlStore`, `256`-char key cap, `4096`-char path cap) with zero blocking network/DB calls on the hot path.
6. **Strict Concurrency Bounds, Idempotent AI Wallet, RFC 5952 IPv6 & Bidirectional HMAC Signing (`v1.2.0`)**:
   - `BoundedTtlStore` enforces `map.size() <= maxEntries` atomically under multi-thread contention (lock-free fast path on existing keys / below-capacity inserts; dedicated `ReentrantLock` only on at-capacity eviction, never nested inside `ConcurrentHashMap.compute()`).
   - `AiWalletShield` issues unique `reservationId` handles (`RESERVED -> SETTLED | RELEASED`, 30-min default TTL) bound to an atomic `GlobalDayState` UTC day object for idempotent `settleReservation`/`releaseReservation` and race-free midnight rollovers.
   - `ClientIpResolver` canonicalizes IPv6 per RFC 5952 §4 and fails closed on `null`/unparseable direct peers (TypeScript preserves `null` fallback for Edge Fetch API unless `requireTrustedPeer: true`, failing closed on malformed peers).
   - `openshield-cloud` signs `POST /api/v1/sync` responses via `X-OpenShield-Response-Timestamp` + `X-OpenShield-Response-Signature` (`HMAC-SHA256(secret, "${ts}.${projectIdLower}.${rawBody}")`), strictly verified by SDKs whenever present and enforced when `requireSignedResponses=true`. Shared `spec/conformance-vectors.json` enforces Java ↔ TypeScript parity.
