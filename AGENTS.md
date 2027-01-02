# OpenShield SDK Agent Guide (`open-shield`)

Authoritative orientation and guardrails for AI agents working in `open-shield` (`io.openshield:openshield-core`, `io.openshield:openshield-spring-boot-starter`, and `@open-shield/nextjs`), paired with the sibling SaaS Control Plane repository `../openshield-cloud`.

## 1. Core Engineering Rules (Always Active)

- **Ponytail (Smallest Complete Change)**: Solve the whole problem with minimal code. Reuse existing primitives (`BoundedTtlStore`, `SlidingWindowCounter`, `TokenBucketStore`, `DistinctResourceTracker`). Never add speculative abstractions or unrequested options.
- **Zero Hot-Path Dependencies**:
  - `openshield-core` (`Java 21+`) and `packages/nextjs` (`TypeScript ESM`) MUST maintain **zero external runtime dependencies** and bounded-memory, amortized `O(1)` hot-path execution (`< 0.1 ms` on the request path).
  - Never perform blocking network/DB calls on the request hot path; Cloud Control Plane sync runs strictly out-of-band (`ControlPlaneAutoSyncLifecycle` / background heartbeat).
- **Mandatory Java <-> TypeScript Parity**:
  - Every defense ring, threat detector, config knob, `BlockReason`, ASPM rule (`AttackSurfaceAdvisor`), or Control Plane sync field MUST stay functionally equivalent across Java (`openshield-core` + `openshield-spring-boot-starter`) and TypeScript (`packages/nextjs`).
- **GDPR Art. 25 Zero-PII Telemetry**:
  - Never log, transmit, or persist raw client IPs, raw JWTs, or user PII in telemetry/heartbeats. Always use daily-salted `SHA-256` pseudonymized hashes (`act_<16hex>`) and session fingerprints (`sfp_...`).
- **English Codebase**: All identifiers, comments, Javadoc/TSDoc, commit messages, and SDK docs in this repo are in **English** (bilingual `IT`/`EN` UI copy lives in `../openshield-cloud`).

## 2. Repository Map

| Path | Responsibility |
| :--- | :--- |
| `openshield-core/` | Pure Java 21+ zero-dependency engine: Rings 1–5 (`ShieldEngine`, `bola/`, `form/`, `ai/`, `controlplane/`, `privacy/`, `telemetry/`, `internal/`) |
| `openshield-spring-boot-starter/` | Spring Boot 3/4 starter: `OpenShieldFilter`, `OpenShieldQuotaInterceptor`, `@ShieldQuota`, `@ShieldProtectedResource`, `@ShieldOwnedResource`, `SpringAttackSurfaceScanner`, `ControlPlaneAutoSyncLifecycle` |
| `packages/nextjs/` | `@open-shield/nextjs` zero-dependency ESM SDK for Next.js 15/16 App Router (`engine.ts`, `bolaShield.ts`, `formShield.ts`, `aiShield.ts`, `aiPipeline.ts`, `controlPlane.ts`) |
| `spec/` | Shared cross-language JSON conformance vectors (`conformance-vectors.json`) executed identically by JUnit 5 and Vitest |
| `docs/` | Living technical architecture (`architecture-and-contracts.md`) and progressive engineering/ADR ledger (`knowledge-log.md`) |
| `.agents/` | Project agents (`agents/`), progressive-disclosure skills (`skills/`), automated `Stop` hook (`hooks.json`), and drift verifier (`scripts/`) |
| `../openshield-cloud/` | Companion proprietary B2B SaaS Control Plane (Next.js 16, `/api/v1/sync`, `/console`, bilingual `/docs`) |

## 3. Progressive 3-Tier Knowledge & Docs Architecture

To keep context windows lean while guaranteeing zero documentation drift, project knowledge is organized into three progressive tiers:

1. **Tier 1 — Always-On Index (`AGENTS.md`)**: Concise invariants, module map, verification commands, and skill triggers (`< 10 KB`).
2. **Tier 2 — On-Demand Domain Skills (`.agents/skills/<name>/SKILL.md` + `references/*.md`)**:
   - `openshield-knowledge-steward`: Rules and automated checks for progressive knowledge & docs evolution.
   - `openshield-5ring-engine`: Rings 1–4 invariants, BOLA/IDOR, FormShield, AI bidirectional pipeline, and Java <-> TS parity matrix.
   - `openshield-control-plane-sync`: Ring 5 `ControlPlaneManager`, HMAC-SHA256 `/api/v1/sync` protocol, ASPM `AttackSurfaceAdvisor`, and GDPR Art. 32 seals.
   - `openshield-release-publishing`: 6-file SDK version synchronization, Maven/npm/GitHub Releases pipelines, and cross-repo doc snippet sync.
3. **Tier 3 — Living Docs (`docs/*.md`, `README.md`, `PUBLISHING.md`, `packages/nextjs/README.md`, and `../openshield-cloud` `/docs`)**: Deep reference docs, public quickstarts, and chronological `docs/knowledge-log.md`.

## 4. Automatic Progressive Knowledge & Docs Protocol (Mandatory)

Whenever a change modifies behavior, config properties, annotations, threat rules, sync payloads, or SDK versions, you **MUST** update the matching knowledge and docs **in the same branch/commit** before finishing:

| Type of Code Change | Required Skill Update (Tier 2) | Required Docs Update (Tier 3) |
| :--- | :--- | :--- |
| New/changed defense ring, `BlockReason`, BOLA, Form, or AI rule | `openshield-5ring-engine` (`SKILL.md` or `references/parity-and-rings-matrix.md`) | `README.md`, `packages/nextjs/README.md`, `docs/knowledge-log.md` (+ `../openshield-cloud` `/docs` if user-facing) |
| Config property in `OpenShieldProperties` or `NextShieldConfig` | `openshield-5ring-engine` or `openshield-control-plane-sync` | Quickstart YAML/TS snippets in `README.md` & `packages/nextjs/README.md` |
| Heartbeat payload, `RemoteFleetPolicy`, ASPM `SecurityGapFinding`, or audit seal | `openshield-control-plane-sync` (`references/hmac-sync-and-aspm-contract.md`) | `docs/architecture-and-contracts.md`, `docs/knowledge-log.md` (+ `../openshield-cloud` types/skills) |
| Non-trivial bug fix, edge-case pitfall, or architectural trade-off | Add pitfall bullet to the owning `SKILL.md` | Append concise entry to `docs/knowledge-log.md` |
| SDK version bump (`vX.Y.Z`) | `openshield-release-publishing` (if release flow changes) | All 6 version files + `README.md`, `PUBLISHING.md`, `packages/nextjs/README.md` (+ `../openshield-cloud` snippets) |
| Brand-new major domain not covered by existing skills | Create `.agents/skills/<new-skill>/SKILL.md` (`<= 140` lines + `references/`) | Register in `AGENTS.md` §3 and document in `docs/` |

### Automated Enforcement (`hooks.json` + Drift Verifier)

- `.agents/hooks.json` runs `.agents/scripts/knowledge-stop-hook.mjs` automatically at turn end (`Stop` event). If production code under `openshield-core/src/main`, `openshield-spring-boot-starter/src/main`, or `packages/nextjs/src` changed without updating skills/docs—or if version/link drift exists—the hook blocks premature completion once and prompts synchronization.
- Before committing or finishing any implementation task, always run:
  ```powershell
  node .agents/scripts/verify-knowledge-sync.mjs --strict-working-tree
  ```

## 5. Build & Verification Gates

Always run all verification checks locally before committing or pushing (never push or tag releases without explicit user authorization):

```powershell
# 1. Knowledge, skill links & 6-way SDK version sync check
node .agents/scripts/verify-knowledge-sync.mjs

# 2. Java 21+ Core + Spring Boot Starter + Javadoc/Sources verification
mvn -B -ntp -Prelease clean verify

# 3. TypeScript / Next.js SDK tests & ESM build
Push-Location packages/nextjs; npm test; npm run build; Pop-Location
```
