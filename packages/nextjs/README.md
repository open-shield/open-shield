# `@open-shield/nextjs`

Plug-and-play, zero-dependency runtime application security shield for **Next.js 15 & 16 App Router** (`src/proxy.ts`, Edge & Node runtimes) — built with full parity alongside `io.openshield:openshield-spring-boot-starter`.

## Key Capabilities (5 Defense Rings)

1. **Ring 1 — Perimeter Deception, Double-Decoded Traversal & Sliding-Window Burst Guard**
   - Drops vulnerability scanners (`/.env`, `/.git/*`, `/wp-login.php`, `/actuator/heapdump`, `*.sql`, `%252e%252e` traversal) *before* expensive auth or SSR executes.
   - Defeats `X-Forwarded-For` spoofing via rightmost-trusted peer resolution and eliminates the `2x` boundary-burst exploit of fixed-window rate limiters.
   - Includes `createNegativeLookupGuard` (stops random-UUID cache-miss amplification), `createCspReportGuard` (per-IP CSP telemetry flood protection), and `buildHardenedSecurityHeaders`.
2. **Ring 2 — Cost-Weighted Token Buckets, Shared-Wi-Fi NAT Immunity & Stolen-Session DLP**
   - Assigns continuous-refill token costs per route while ensuring verified `TRUSTED` professionals never suffer false-positive blocks on shared corporate/hospital NAT IPs.
   - Tracks distinct protected records per session window and revokes compromised JWT fingerprints (`401 SESSION_REVOKED`) in `O(1)` memory.
3. **Ring 3 — Zero-CAPTCHA Form & Browser/Scanner Armor**
   - Blocks headless form spam via decoy fields + HMAC-SHA256 render-timing tokens (`createFormShield`) without third-party tracking CAPTCHAs.
   - Intercepts offensive scanners (`sqlmap`, `nikto`, `nuclei`, `zgrab`, `gobuster`) and validates W3C `Sec-Fetch-Site` cross-site mutations.
4. **Ring 4 — AI Prompt-Injection, Invisible Unicode Smuggling & Denial-of-Wallet Shield**
   - `createAiPromptShield` strips invisible Unicode Tag characters (`U+E0000..U+E007F`), catches EN/IT instruction overrides & delimiter breakouts, and wraps untrusted inputs in **Spotlighting** boundaries.
   - `createAiWalletShield` enforces atomic Per-Actor Daily Caps and a Global Daily Hard Kill-Switch in micro-currency (`1 EUR/USD = 1_000_000 micros`).
5. **Ring 5 — Live Control Plane, Under-Attack Lockdown & GDPR Pseudonymized Telemetry**
   - `createControlPlaneManager` computes a 0–100 Security Posture Score (`A+` to `D`), runs isolated 5-Ring Diagnostic Self-Tests in microseconds, hot-swaps `observe` <-> `enforce` at runtime without restarts, and anonymizes client IPs via daily-salted `SHA-256` (`act_<16hex>`).

## Quick Start (`src/proxy.ts` in Next.js 16)

### Install

```bash
# From npm (once published)
npm install @open-shield/nextjs

# Or directly from a signed GitHub Release tarball
npm install https://github.com/open-shield/open-shield/releases/download/v0.7.1/openshield-nextjs-0.7.1.tgz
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
```

## License

Apache License 2.0 — Copyright 2026 Orazio Spada.
