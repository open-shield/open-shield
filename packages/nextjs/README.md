# `@openshield/nextjs`

Zero-dependency runtime security shield for Next.js App Router (`proxy.ts`), Edge, and Node runtimes:

* **Deception & Honeypot Traps** (`/.env`, `/.git/*`, `/wp-login.php`, double-encoded path traversal) dropped *before* expensive auth/SSR runs.
* **Sliding-Window Pre-Auth Burst Guard** & **Progressive Auto-Quarantine** (`401`/`403`/`404` enumeration).
* **`createNegativeLookupGuard`** — stops random-UUID cache-miss amplification on slug redirect lookups.
* **`createCspReportGuard`** — per-IP sliding-window guard preventing `/api/csp-report` telemetry silencing.
* **`buildHardenedSecurityHeaders`** — SSG/ISR-safe security headers (1-year HSTS, COOP, CSP `form-action` lock).
