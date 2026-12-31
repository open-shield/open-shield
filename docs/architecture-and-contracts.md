# OpenShield Architecture & Cross-Repo Contracts (`v0.8.1`)

Living technical reference for the **OpenShield** Open-Core Data Plane (`open-shield`) and its bidirectional runtime interface with the **OpenShield Cloud** Commercial Control Plane (`../openshield-cloud`).

---

## 1. System Topology

```text
┌────────────────────────────────────────────────────────────────────────────┐
│ Customer Application Boundary (< 0.1 ms In-Process Hot Path, Zero DB/Net) │
│                                                                            │
│  Spring Boot 3/4 (io.openshield)         Next.js 15/16 (@open-shield/nextjs)│
│  ├── OpenShieldFilter (Ring 1 & 3)       ├── wrapProxy() (Ring 1, 2 & 3)   │
│  ├── OpenShieldQuotaInterceptor (2/2B)   ├── createBolaGuard / OpaqueIds   │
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

## 2. Defense Rings Summary (`v0.8.1`)

| Ring | Module | Core Primitives | Guarantees |
| :--- | :--- | :--- | :--- |
| **Ring 1** | Perimeter Deception & Burst | `HoneypotMatcher`, `SlidingWindowCounter`, `QuarantineRegistry`, `BoundedTtlStore` | Double-decoded `%252e%252e` traversal armor, honeypot traps (`/.env`, `/.git`), `4x` progressive enumeration quarantine, bounded RAM. |
| **Ring 2** | Quotas, NAT Immunity & DLP | `TokenBucketStore`, `DistinctResourceTracker`, `RevokedSessionStore` | `ActorTier.TRUSTED` immunity on shared corporate/hospital Wi-Fi; surgical `401 SESSION_REVOKED` (`sfp_*`) on mass record scraping. |
| **Ring 2B** | BOLA / IDOR Runtime Armor | `BolaGuard`, `OpaqueIdSigner`, `@ShieldOwnedResource` | Pre-controller ownership check (`stealthNotFound`), actor-bound `oid1.*` opaque handles, zero-code `403/404` probe detector. |
| **Ring 3** | Zero-CAPTCHA Form & Browser | `FormShield`, `BrowserSignalInspector` | Decoy fields + HMAC timing tokens (`ost1.<ts>.<mac>`), offensive scanner UA trap (`sqlmap`, `nuclei`, `nikto`), W3C `Sec-Fetch-Site` guard. |
| **Ring 4** | Bidirectional AI & Wallet | `AiPromptShield`, `AiRagSanitizer`, `AiOutputRedactor`, `AiCanaryGuard`, `AiWalletShield` | `U+E0000` ASCII smuggling stripper, EN/IT jailbreak & RAG sanitizer, Spotlighting, streaming SSE PII redactor, canary leak detector, micro-currency daily cap. |
| **Ring 5 & 5B** | Control Plane, ASPM & GDPR Vault | `ControlPlaneManager`, `ControlPlaneSyncClient`, `AttackSurfaceAdvisor` | Live `OBSERVE <-> ENFORCE` & Under-Attack Lockdown hot-swap, live route ASPM gap findings, SHA-256 GDPR Art. 32 / NIS2 audit attestation. |

---

## 3. Data-Plane <-> Control-Plane Contract Invariants

1. **Zero-PII Gate**: Every actor identifier leaving the SDK (`recentEvents[].actorHash`) or accepted by `openshield-cloud` MUST conform to `^act_[0-9a-f]{16}$` (daily-salted SHA-256). Query parameters and fragments are stripped from `sanitizedPath`.
2. **Idempotent Monotonic Policy Sync**: `RemoteFleetPolicy.policyVersion` is strictly monotonic per tenant project. SDK instances only apply `desiredPolicy` when `policyVersion > appliedPolicyVersion`.
3. **ASPM Exact-Segment Rule**: `AttackSurfaceAdvisor` matches sensitive entities (`patient(s)`, `invoice(s)`, `file(s)`, `document(s)`, `record(s)`, etc.) by exact path segment and skips internal/webhook/sync prefixes (`/error`, `/actuator`, `/webhooks/`, `/api/sync/`).
