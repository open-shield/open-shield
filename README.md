# OpenShield (`io.openshield` / `@openshield/nextjs`) — v0.3.0

Plug-and-play, zero-latency runtime application security shield for modern SaaS portals and APIs.
Built with full Java (`io.openshield:openshield-core`, `io.openshield:openshield-spring-boot-starter`) and TypeScript (`@openshield/nextjs`) parity, zero external runtime database dependencies, and dual `OBSERVE` / `ENFORCE` rollout modes.

## Modules Included

### Module 1 — Perimeter Deception, Pre-Auth Burst & Auto-Quarantine
* **Deception & Honeypot Engine** (`/.env`, `/.git/*`, `/wp-login.php`, `/actuator/heapdump`, `/etc/passwd`, `*.sql`, double URL-encoded path traversal `..` / `%2e%2e`).
* **Lock-Free Sliding-Window Burst Guard** (eliminates the `2x` boundary-burst exploit of fixed-window rate limiters in `O(1)` memory).
* **Enumeration & BOLA Auto-Quarantine** (detects `401`/`403`/`404` probing storms and escalates quarantine durations `4x` on repeat strikes).
* **Memory-Exhaustion DDoS Resistance** (`BoundedTtlStore` caps tracked actors in RAM under million-IP spoofed floods).
* **GDPR-by-Design Telemetry** (`PrivacyIpHasher` anonymizes raw IPs via `SHA-256` with a daily rotating salt and strips query strings / CRLF log injection).

### Module 2 — Cost-Weighted Token Buckets, Trusted-Tier Immunity & Stolen-Session DLP
* **Continuous-Refill Token Bucket (`TokenBucketStore`)**: assigns custom token `cost` weights per route (via YAML `openshield.quotas.routes` or Java `@ShieldQuota(name = "...", cost = 25)`) plus dedicated route buckets for public signup/lead forms.
* **Shared-IP NAT Immunity (`ActorTier.TRUSTED`)**: cryptographically verified professionals (`ROLE_DOCTOR`, `ROLE_ADMIN`, Enterprise SaaS tiers) bypass shared-IP NAT quarantines (e.g. shared hospital/clinic Wi-Fi) so a malicious guest on the same network can never block a working professional.
* **Anti-Exfiltration DLP & Surgical Session Revocation (`DistinctResourceTracker` + `RevokedSessionStore`)**: tracks distinct protected records accessed per session window. If malware hijacks a professional's session token and scrapes across distinct records (or hits a honeypot trap), OpenShield immediately revokes that token's SHA-256 fingerprint (`HTTP 401 SESSION_REVOKED`) and triggers `CompromisedSessionHandler` while allowing the real human to re-authenticate cleanly in seconds.

### Module 3 — Zero-CAPTCHA Form & Browser Armor
* **Invisible Form Bot Armor (`FormShield` / `createFormShield`)**: blocks headless spam bots without hurting human UX or conversion rates by combining decoy honeypot fields with HMAC-SHA256 signed render-timestamp tokens (`ost1.<ts>.<mac>`).
* **Offensive Scanner Signature Trap (`BrowserSignalInspector` / `isOffensiveScannerUserAgent`)**: detects and quarantines automated offensive scanners (`sqlmap`, `nikto`, `nuclei`, `zgrab`, `masscan`, `gobuster`, `acunetix`, `nessus`) at the edge.
* **W3C `Sec-Fetch-Site` Cross-Site Mutation Guard (`isDisallowedCrossSiteMutation`)**: blocks cross-site `POST`/`PUT`/`PATCH`/`DELETE` CSRF attempts using browser-enforced Fetch Metadata headers.

### Module 4 — AI Prompt-Injection, Unicode Smuggling & Denial-of-Wallet Shield
* **Prompt-Injection & ASCII-Smuggling Guard (`AiPromptShield` / `createAiPromptShield`)**:
  * Strips and flags invisible Unicode Tag block `U+E0000..U+E007F` (ASCII smuggling), zero-width joiners, and Trojan-Source bidirectional overrides.
  * Detects structural LLM special-token breakouts (`<|im_start|>`, `[INST]`, `</system>`), EN/IT instruction-override jailbreaks, and system-prompt exfiltration attempts.
  * Implements Microsoft's **Spotlighting** randomized cryptographic boundary markers (`spotlightUntrustedData`) to isolate untrusted third-party text (booking notes, emails, OCR documents) as passive data.
* **Denial-of-Wallet Circuit Breaker (`AiWalletShield` / `createAiWalletShield`)**: tracks LLM token spend in micro-currency units (`1 EUR/USD = 1_000_000 micros`) with both **Per-Actor Daily Spend Caps** and a **Global Daily Hard Kill-Switch** (`Try-Reserve` before LLM call + `Settle-Actual` refund after response).

## Build & Test

```bash
# Java 21+ (Core + Spring Boot 3.x / 4.x Starter)
mvn -B -ntp -s settings-maven-central.xml clean install

# TypeScript / Next.js 15 & 16
cd packages/nextjs && npm test && npm run build
```
