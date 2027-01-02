# `@open-shield/nextjs`

Plug-and-play, zero-dependency runtime application security shield for **Next.js 15 & 16 App Router** (`src/proxy.ts`, Edge & Node runtimes) — built with full parity alongside `io.openshield:openshield-spring-boot-starter`.

## Key Capabilities (5 Defense Rings)

1. **Ring 1 — Perimeter Deception, Double-Decoded Traversal & Sliding-Window Burst Guard**
   - Drops vulnerability scanners (`/.env`, `/.git/*`, `/wp-login.php`, `/actuator/heapdump`, `*.sql`, `%252e%252e` traversal) *before* expensive auth or SSR executes.
   - Defeats `X-Forwarded-For` spoofing via rightmost-trusted peer resolution and eliminates the `2x` boundary-burst exploit of fixed-window rate limiters.
   - Includes `createNegativeLookupGuard` (stops random-UUID cache-miss amplification), `createCspReportGuard` (per-IP CSP telemetry flood protection), and `buildHardenedSecurityHeaders`.
2. **Ring 2 — Token Buckets, NAT Immunity, Stolen-Session DLP & BOLA/IDOR Armor**
   - Assigns continuous-refill token costs per route while ensuring verified `TRUSTED` professionals never suffer false-positive blocks on shared corporate/hospital NAT IPs.
   - Tracks distinct protected records per session window and revokes compromised JWT fingerprints (`401 SESSION_REVOKED`) in bounded memory (amortized `O(1)` hot path), paired with `createBolaGuard` and actor-bound `createOpaqueIdSigner` (`oid1.*`).
3. **Ring 3 — Zero-CAPTCHA Form & Browser/Scanner Armor**
   - Blocks headless form spam via decoy fields + HMAC-SHA256 render-timing tokens (`createFormShield`) without third-party tracking CAPTCHAs.
   - Intercepts offensive scanners (`sqlmap`, `nikto`, `nuclei`, `zgrab`, `gobuster`) and validates W3C `Sec-Fetch-Site` cross-site mutations.
4. **Ring 4 — Bidirectional AI Pipeline, Unicode Smuggling & Denial-of-Wallet Shield**
   - `createAiPromptShield` & `createAiBidirectionalPipeline` strip invisible Unicode Tag characters (`U+E0000..U+E007F`), sanitize untrusted RAG chunks, redact streaming SSE PII leaks, detect canary token exfiltration, and wrap untrusted inputs in **Spotlighting** boundaries.
   - `createAiWalletShield` enforces atomic Per-Actor Daily Caps and a Global Daily Hard Kill-Switch in micro-currency (`1 EUR/USD = 1_000_000 micros`) with idempotent `reservationId` settlement (`settleReservation` / `releaseReservation`).
5. **Ring 5 & Ring 6 — Live Control Plane, ASPM Gap Advisor & Sentinel Surgical Directives**
   - `createControlPlaneManager` & `analyzeAttackSurface` compute a 0–100 Security Posture Score (`A+` to `D`), surface live route configuration gaps, run isolated 5-Ring Diagnostic Self-Tests in microseconds, hot-swap `observe` <-> `enforce`, enforce Zero-PII cross-instance `quarantinedActorHashes` (`act_<16hex>`) and TTL-bounded `temporaryRouteRules` pushed by **OpenShield Sentinel Live AI**, and micro-flush anomalies in `~1s`.

## Quick Start (`src/proxy.ts` in Next.js 16)

### Install

```bash
# From npm
npm install @open-shield/nextjs

# Or directly from a signed GitHub Release tarball
npm install https://github.com/open-shield/open-shield/releases/download/v1.2.0/open-shield-nextjs-1.2.0.tgz
```

### Protect Your Next.js Proxy

```ts
import {
  createControlPlaneManager,
  createNextShield,
  fingerprintToken,
} from "@open-shield/nextjs";
import { NextResponse, type NextRequest } from "next/server";

export const shield = createNextShield({
  mode: process.env.OPENSHIELD_MODE === "observe" ? "observe" : "enforce",
  ipStrategy: "rightmost_forwarded_for",
  maxTrustedProxyHops: 2,
  deferIpQuarantineToPostAuth: true, // Pair with wrapRouteHandler for Shared-Wi-Fi NAT Immunity
  preAuthBurst: { maxRequests: 200, windowSeconds: 10 },
  autoQuarantine: { maxErrors: 30, windowSeconds: 30, baseBanSeconds: 900 },
  browser: { blockOffensiveScanners: true },
  exfiltration: {
    enabled: true,
    windowSeconds: 60,
    maxDistinctResources: 35,
    patterns: [
      {
        category: "customer-record",
        pathRegex: /^\/app\/records\/([0-9a-f-]{36})(?:\/|$)/i,
      },
    ],
  },
});

export const controlPlane = createControlPlaneManager({ engine: shield.engine });

export const proxy = shield.wrapProxy(async (request: NextRequest) => {
  return NextResponse.next();
});

// Post-Auth Route Handler (app/api/records/[id]/route.ts):
// export const GET = shield.wrapRouteHandler(
//   { resolveActor: async (req) => verifyServerSession(req) },
//   async (req, ctx) => Response.json({ ok: true }),
// );
```

## License

Apache License 2.0 — Copyright 2026 Orazio Spada.
