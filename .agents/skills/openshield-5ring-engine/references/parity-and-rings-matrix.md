# Java 21+ <-> TypeScript Parity Matrix (Rings 1–4)

Every behavioral change to a defense module MUST update both sides of this table and their paired unit tests.

| Capability | Java (`openshield-core` / `openshield-spring-boot-starter`) | TypeScript (`packages/nextjs/src/`) | Primary Tests |
| :--- | :--- | :--- | :--- |
| **Core Engine & Modes** | `ShieldEngine.java`, `ShieldConfig.java`, `ShieldMode.java`, `ShieldDecision.java`, `BlockReason.java` | `engine.ts`, `types.ts` | `ShieldEngineTest.java`, `index.test.ts` |
| **Ring 1 Stores & Deception** | `BoundedTtlStore.java`, `SlidingWindowCounter.java`, `HoneypotMatcher.java`, `QuarantineRegistry.java` | `engine.ts`, `negativeLookupGuard.ts`, `cspReportGuard.ts`, `headers.ts` | `ShieldEngineTest.java`, `index.test.ts` |
| **Ring 2 Quotas & Session DLP** | `TokenBucketStore.java`, `DistinctResourceTracker.java`, `RevokedSessionStore.java`, `OpenShieldQuotaInterceptor.java`, `@ShieldQuota`, `@ShieldProtectedResource` | `engine.ts` (`exfiltration`, `routeQuotas`, `revokeSessionOnViolation`), `index.ts` (`wrapRouteHandler`) | `ShieldEngineTest.java`, `OpenShieldSpringIntegrationTest.java`, `index.test.ts` |
| **Ring 2B BOLA / IDOR** | `bola/BolaGuard.java`, `bola/OpaqueIdSigner.java`, `bola/ResourceOwnershipResolver.java`, `@ShieldOwnedResource` | `bolaShield.ts` (`createBolaGuard`, `createOpaqueIdSigner`), `index.ts` (`wrapRouteHandler`) | `BolaIdorTest.java`, `OpenShieldSpringIntegrationTest.java`, `index.test.ts` |
| **Ring 3 Form & Browser** | `form/FormShield.java`, `form/BrowserSignalInspector.java`, `OpenShieldFilter.java` | `formShield.ts` (`createFormShield` 128-bit HMAC, `isOffensiveScannerUserAgent`, `isDisallowedCrossSiteMutation`) | `Modules3And4Test.java`, `index.test.ts` |
| **Ring 4 Inbound AI & Wallet** | `ai/AiPromptShield.java`, `ai/AiWalletShield.java`, `ai/PromptThreatType.java` | `aiShield.ts` (`createAiPromptShield`, `createAiWalletShield` via `BoundedTtlStore`) | `Modules3And4Test.java`, `index.test.ts` |
| **Ring 4 Bidirectional AI** | `ai/AiBidirectionalPipeline.java`, `ai/AiOutputRedactor.java`, `ai/AiRagSanitizer.java`, `ai/AiCanaryGuard.java` | `aiPipeline.ts` (`createAiBidirectionalPipeline`, `createAiOutputRedactor`, `createAiRagSanitizer`, `createAiCanaryGuard`) | `AiBidirectionalPipelineTest.java`, `index.test.ts` |
| **Privacy, Fingerprints & Proxy IP** | `privacy/PrivacyIpHasher.java` (`sfp_<32hex>`), `privacy/ClientIpResolver.java`, `TrustedClientIpResolver.java`, `SessionFingerprintExtractor.java` | `privacy.ts` (`hmacSha256Prefix32Hex`), `engine.ts` (`fingerprintToken`, `extractBearerFingerprint`, `resolveTrustedClientIp`) | `Module5ControlPlaneTest.java`, `index.test.ts` |
