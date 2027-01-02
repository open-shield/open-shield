<p align="left">
  <img src="./docs/assets/openshield-lockup.svg" alt="OpenShield Logo" width="260" />
</p>

# OpenShield (`cloud.openshield` · `@open-shield/nextjs`)

[![OpenShield CI](https://github.com/open-shield/open-shield/actions/workflows/ci.yml/badge.svg)](https://github.com/open-shield/open-shield/actions/workflows/ci.yml)
[![Release SDKs](https://github.com/open-shield/open-shield/actions/workflows/release-sdk.yml/badge.svg)](https://github.com/open-shield/open-shield/actions/workflows/release-sdk.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](./LICENSE)
[![Java 21+](https://img.shields.io/badge/Java-21%2B-orange.svg)](./pom.xml)
[![Next.js 15/16](https://img.shields.io/badge/Next.js-15%20%7C%2016-black.svg)](./packages/nextjs)

**OpenShield** is a plug-and-play, zero-latency **Runtime Application Security & Compliance Engine** for modern SaaS portals, healthcare/fintech workspaces, and AI-enabled APIs.

It ships with full **Java 21+ / Spring Boot** (`cloud.openshield:openshield-core`, `cloud.openshield:openshield-spring-boot-starter`) and **TypeScript / Next.js** (`@open-shield/nextjs`) parity, **zero external database/Redis dependencies** on the hot path, and live **`OBSERVE` <-> `ENFORCE` runtime hot-swap**.

---

## Why OpenShield?

Perimeter CDNs and traditional network WAFs see raw TCP/HTTP packets, not **authenticated application context**. That blind spot creates three painful gaps for modern SaaS teams:

1. **False Positives on Shared Corporate / Hospital Wi-Fi (NAT)**: When one guest device on a clinic, university, or office Wi-Fi triggers an IP block, traditional IP rate limiters lock out every legitimate professional behind that same public IP.
2. **Post-Auth Scraping & Stolen Sessions (BOLA / DLP)**: Once malware or a browser extension steals a valid session cookie/JWT, perimeter WAFs wave every request through while hundreds of customer records are quietly exfiltrated.
3. **LLM Prompt-Injection & Denial-of-Wallet**: Indirect prompt injection (including invisible Unicode `U+E0000` ASCII smuggling) and automated token-draining loops bypass classic regex WAF rules and can burn thousands of euros in cloud AI spend overnight.

OpenShield runs **inside your application boundary** with **bounded memory and amortized `O(1)` hot-path execution (`< 0.1 ms`)** (fast-path lookups/updates without global locks; bounded worst-case eviction shedding when capacity is reached), combining perimeter deception with post-authentication role awareness, surgical session revocation, idempotent AI guardrails, and cryptographically sealed GDPR Art. 32 compliance attestations.

---

## 5-Ring Defense Architecture

| Ring | Protection Layer | Threats Neutralized | Regulatory & OWASP Mapping |
| :--- | :--- | :--- | :--- |
| **Ring 1** | **Perimeter Deception, Double-Decoded Traversal & Sliding-Window Burst** | `.env` / `.git` / `wp-login.php` / `actuator` probes, `%252e%252e` traversal, `2x` window-boundary bursts, `401/403/404` enumeration storms (`4x` progressive quarantine), OOM map floods (`BoundedTtlStore`) | OWASP API4:2023, API8:2023 · GDPR Art. 32(1)(b) |
| **Ring 2** | **Cost-Weighted Token Buckets, NAT Immunity, Session DLP & BOLA/IDOR Armor** | Expensive endpoint abuse, shared-IP NAT lockouts (`ActorTier.TRUSTED` immunity), mass record scraping (`DistinctResourceTracker` + `401 SESSION_REVOKED`), cross-owner ID probing (`@ShieldOwnedResource`, `BolaGuard`, `OpaqueIdSigner`) | OWASP API1:2023 (BOLA), API6:2023 · GDPR Art. 32(1)(d) & Art. 33 |
| **Ring 3** | **Zero-CAPTCHA Form & Browser/Scanner Armor** | Headless form spam (`FormShield` decoy + HMAC-SHA256 render-timing tokens `ost1.<ts>.<mac>`), offensive scanners (`sqlmap`, `nikto`, `nuclei`, `zgrab`), cross-site `Sec-Fetch-Site` mutations | OWASP OAT-014, CSRF · GDPR Art. 25 (Zero Third-Party Tracking CAPTCHA) |
| **Ring 4** | **Bidirectional AI Pipeline, Unicode Smuggling & Denial-of-Wallet Shield** | Invisible Unicode Tag (`U+E0000..U+E007F`) smuggling, EN/IT jailbreaks, RAG poisoning (`AiRagSanitizer`), Spotlighting, streaming SSE PII redaction (`AiOutputRedactor`), canary leak kill-switch (`AiCanaryGuard`), runaway LLM spend (`AiWalletShield`) | OWASP LLM01:2025, LLM02:2025, LLM10:2025 · GDPR Art. 32 |
| **Ring 5** | **Runtime Control Plane, ASPM Gap Advisor & GDPR Art. 32 Audit Attestation** | Zero-downtime `OBSERVE` <-> `ENFORCE` hot-swap, 1-click **Under-Attack Lockdown**, HMAC-SHA256 Cloud Fleet Sync, live **Attack Surface & Security Gap Advisor** (`AttackSurfaceAdvisor`), daily-salted `SHA-256` pseudonymization, `SHA-256`-sealed GDPR/NIS2 Audit Report | OWASP API9:2023 · GDPR Art. 25 & Art. 32(1)(d) · NIS2 |

---

## 60-Second Quick Start

### A. Spring Boot (`openshield-spring-boot-starter`)

#### 1. Add Dependency (`pom.xml` — Maven Central)

```xml
<dependency>
    <groupId>cloud.openshield</groupId>
    <artifactId>openshield-spring-boot-starter</artifactId>
    <version>1.2.0</version>
</dependency>
```

*(Also mirrored to [GitHub Packages](https://maven.pkg.github.com/open-shield/open-shield) and [GitHub Releases](https://github.com/open-shield/open-shield/releases) for air-gapped / vendored builds — see [PUBLISHING.md](./PUBLISHING.md).)*

#### 2. Configure (`application.yml`)

```yaml
openshield:
  enabled: true
  mode: ${OPENSHIELD_MODE:observe} # Start in observe, hot-swap or switch to enforce
  ip-strategy: rightmost_forwarded_for
  max-trusted-proxy-hops: 2        # Peels trusted proxy hops right-to-left (RFC 5952 IPv6 canonical)
  # Recommended in production Kubernetes/VPC clusters: replace wide RFC 1918 defaults with exact ingress/LB CIDRs
  # trusted-proxies:
  #   - 127.0.0.1/32
  #   - 169.254.1.0/24
  #   - 10.128.0.0/20
  trusted-roles:
    - ROLE_DOCTOR
    - ROLE_ADMIN
  trusted-quota-behavior: revoke_session_and_alert
  exfiltration:
    enabled: true
    window-seconds: 60
    max-distinct-resources: 35
    patterns:
      - category: customer-record
        path-regex: "^/api/v1/customers/([0-9a-fA-F-]{36})(?:/|$)"
  browser:
    block-offensive-scanners: true
  ai:
    max-actor-daily-micros: 2500000    # 2.50 EUR/USD per user/day
    max-global-daily-micros: 15000000  # 15.00 EUR/USD global daily kill-switch
```

---

### B. Next.js 15 & 16 App Router (`@open-shield/nextjs`)

```bash
# From npm
npm install @open-shield/nextjs

# Or directly from GitHub Releases (zero auth required)
npm install https://github.com/open-shield/open-shield/releases/download/v1.2.0/open-shield-nextjs-1.2.0.tgz
```

```ts
// src/proxy.ts
import { createControlPlaneManager, createNextShield } from "@open-shield/nextjs";
import { NextResponse, type NextRequest } from "next/server";

const shield = createNextShield({
  mode: process.env.OPENSHIELD_MODE === "observe" ? "observe" : "enforce",
  browser: { blockOffensiveScanners: true },
});

export const controlPlane = createControlPlaneManager({ engine: shield.engine });
export const proxy = shield.wrapProxy(async (_req: NextRequest) => NextResponse.next());
```

---

## Repository Modules

- [`openshield-core`](./openshield-core): Pure Java 21+ zero-dependency decision engine, sliding-window & Token-Bucket stores, DLP tracker, `FormShield`, `AiPromptShield`, `AiWalletShield`, and `ControlPlaneManager`.
- [`openshield-spring-boot-starter`](./openshield-spring-boot-starter): Auto-configured servlet filter (`OpenShieldFilter`), Spring Security role-aware quota & DLP interceptor (`OpenShieldQuotaInterceptor`), `@ShieldQuota` / `@ShieldProtectedResource` annotations, and RFC 7807 `application/problem+json` responses.
- [`packages/nextjs`](./packages/nextjs): Zero-dependency ESM TypeScript SDK (`@open-shield/nextjs`) for Next.js App Router, Edge, and Node.js runtimes.

---

## Build & Verify Locally

```bash
# Java 21+ (Core + Spring Boot Starter + Sources + Javadoc)
mvn -B -ntp -Prelease clean verify

# TypeScript / Next.js SDK
cd packages/nextjs
npm install
npm test
npm run build
```

---

## Open-Core Licensing & Commercial Control Plane

- **Open-Core Data Plane SDKs (`openshield-core`, `openshield-spring-boot-starter`, `@open-shield/nextjs`)**: Licensed under the permissive **[Apache License 2.0](./LICENSE)** — safe to embed in commercial SaaS, healthcare, fintech, and enterprise applications with zero runtime lock-in.
- **OpenShield Commercial Control Plane & Enterprise Governance**: Multi-service centralized dashboard, cross-instance ban synchronization, managed webhook alerting, and custom DPO/ISO 27001 compliance packs. For B2B licensing, architecture consulting, or enterprise onboarding, see [PUBLISHING.md](./PUBLISHING.md) or contact **Orazio Spada** (`orazio.spada.92@gmail.com`).
