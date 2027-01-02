---
name: openshield-control-plane-sync
description: >-
  Guide to Ring 5 Runtime Control Plane (ControlPlaneManager,
  ControlPlaneSyncClient, RemoteFleetPolicy), Module 5B Runtime Attack Surface
  & Security Gap Advisor (AttackSurfaceAdvisor / SpringAttackSurfaceScanner),
  SHA-256 GDPR Art. 32 compliance attestations, and the bidirectional HMAC-SHA256
  POST /api/v1/sync contract with openshield-cloud. Use whenever modifying
  controlplane/**, telemetry, ASPM gap findings, or cloud sync protocols.
---

# OpenShield Ring 5 Control Plane, ASPM & Cloud Sync Guide

Ring 5 bridges the zero-latency in-process Data Plane SDKs (`open-shield`) with the multi-tenant Commercial SaaS Control Plane (`../openshield-cloud`) via out-of-band, zero-PII, HMAC-SHA256 signed heartbeats.

For the exact wire JSON schema, HTTP signature headers, and `AttackSurfaceAdvisor` rule IDs, see [references/hmac-sync-and-aspm-contract.md](./references/hmac-sync-and-aspm-contract.md).

---

## 1. Core Architectural Invariants

1. **Out-of-Band & Fail-Open Network Resilience**:
   - Heartbeat sync (`ControlPlaneAutoSyncLifecycle` every `syncIntervalSeconds`, default `30s`, adaptive `recommendedSyncSeconds` `10s` during active Sentinel incidents, plus `~1s` debounced fast-flush on new `SecurityEvent`) MUST NEVER block incoming application requests.
   - Network timeouts (`4s` connect / `5s` request) or Cloud unavailability return `SyncOutcome(configured=true, delivered=false, ...)` while the local `ShieldEngine` continues enforcing its active policy with zero degradation.
2. **Cryptographic Authentication (`HMAC-SHA256`) & Transport Guard**:
   - Outbound request signature: `<epochSeconds>.<rawJsonPayload>` using UTF-8 `hmacSecret`. Never use predictable fallback secrets: remote sync stays disabled (`configured = false`) unless an explicit non-blank `hmacSecret`/`syncSecret` is provided, and `computeHmacSignature` / `computeControlPlaneHmac` throw when unconfigured.
   - Inbound response signature (`v1.2.0`): `X-OpenShield-Response-Timestamp` (`±300s`) + `X-OpenShield-Response-Signature: sha256=<64hex>` over `<epochSeconds>.<projectIdLower>.<rawResponseBody>`. Strictly verified whenever present; enforced even when absent if `requireSignedResponses` (`openshield.control-plane.require-signed-responses`) is `true`. Response `projectId` must also match `syncClient.projectId()`.
   - Remote `endpointUrl` MUST use `https://` (cleartext `http://` is permitted only for loopback `localhost` / `127.0.0.1` / `[::1]` or explicit `allowInsecureHttp`).
   - Header `X-OpenShield-Signature: sha256=<hex>` paired with `X-OpenShield-Timestamp: <epochSeconds>` (`±300s` replay window enforced by `openshield-cloud`), `X-OpenShield-Project`, and `X-OpenShield-Key`.
3. **Monotonic `policyVersion` Hot-Swap, Pre-Validation & Low-Cardinality Health Metrics (`v1.2.0`)**:
   - `applyRemotePolicy(RemoteFleetPolicy)` pre-validates `policyVersion > appliedPolicyVersion`, `projectId` binding, and RFC 5952 IP literal canonicalization before mutating `ShieldEngine`, and applies remote `mode` (`OBSERVE`/`ENFORCE`), `underAttackLockdown`, `allowlistedIps`, `quarantinedIps`, `pardonedActorHashes`, `quarantinedActorHashes` (with `00:00 UTC` rollover continuity), and `temporaryRouteRules` (`SENTINEL_ROUTE_THROTTLE`, hard-excluding `/`, `/health`, `/actuator*`, `/_next*`, `*/webhooks/*`, `/api/v1/sync`).
   - `ControlPlaneManager.healthMetrics()` exposes low-cardinality operational counters (`storeEvictions`, `storeExpiredEvictions`, `storeCapacitySheds`, `invalidPeerFallbacks`, `duplicateSettlementsIgnored`, `syncFailures`, `invalidResponseSignatures`) with zero PII or dynamic labels.
4. **GDPR Art. 25 Zero-PII Guarantee & Fleet Seed**:
   - Heartbeat `recentEvents` only emit `act_<16hex>` daily-salted SHA-256 actor hashes and query-stripped `sanitizedPath`. When `hmacSecret` is configured without a custom `privacySaltSeed`, Java and TypeScript derive `SHA-256("openshield-fleet-privacy-v1:" + hmacSecret)` (`32` hex chars) so `act_<16hex>` correlates across replicas without sharing raw IPs.
5. **Module 5B — Runtime Attack Surface & Security Gap Advisor (`AttackSurfaceAdvisor`)**:
   - Cross-references live discovered routes (`SpringAttackSurfaceScanner` in Spring Boot; `registerAttackSurface` + `analyzeAttackSurface` in Next.js) against active `ShieldConfig`, applying identical posture score deductions (`-5` HIGH, `-2` MEDIUM, capped at `-30`) and emitting `gapFindings` + `aiGlobalSpentTodayMicros` / `aiGlobalDailyLimitMicros` in heartbeats across both Java and TypeScript.
   - Flags `OBSERVE` mode, disabled BOLA/CSRF guards, uncovered sensitive entity routes (`patients`, `invoices`, `files`, `documents`, `records`, etc.), unthrottled public mutation endpoints, and unmetered `/ai/` or `/llm/` routes.
   - **False-positive guard (`v0.8.1` invariant)**: Match **exact path segments** (never substring matches) and skip `/error`, `/actuator`, `/webhooks/`, and `/api/sync/` internal routes.

---

## 2. Cross-Repo Compatibility Checklist (`open-shield` <-> `openshield-cloud`)

Whenever adding or changing fields in `buildHeartbeatJson()` / `RemoteFleetPolicy`:
1. Keep fields **backward-compatible** (optional with safe defaults on both SDK and `../openshield-cloud/src/lib/fleetStore.ts`).
2. Update both Java (`ControlPlaneManager.java`, `RemoteFleetPolicy.java`) and TypeScript (`packages/nextjs/src/controlPlane.ts`).
3. Update [references/hmac-sync-and-aspm-contract.md](./references/hmac-sync-and-aspm-contract.md) and [`docs/architecture-and-contracts.md`](../../../docs/architecture-and-contracts.md).

---

## 3. Verification

```powershell
# Java Ring 5 + ASPM unit tests
mvn -B -ntp -Dtest=Module5ControlPlaneTest,AttackSurfaceAdvisorTest test

# Next.js Control Plane + ASPM tests
Push-Location packages/nextjs; npm test; Pop-Location
```
