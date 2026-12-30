# OpenShield (`io.openshield` / `@openshield/nextjs`) — v0.4.0

Plug-and-play, zero-latency runtime application security shield and B2B Control Plane for modern SaaS portals and APIs.
Built with full Java (`io.openshield:openshield-core`, `io.openshield:openshield-spring-boot-starter`) and TypeScript (`@openshield/nextjs`) parity, zero external runtime database dependencies, and live `OBSERVE` / `ENFORCE` hot-swap.

## 5-Module Defense Architecture

### Module 1 — Perimeter Deception, Pre-Auth Burst & Auto-Quarantine
* **Deception & Honeypot Engine** (`/.env`, `/.git/*`, `/wp-login.php`, `/actuator/heapdump`, `/etc/passwd`, `*.sql`, double URL-encoded path traversal `..` / `%2e%2e`).
* **Lock-Free Sliding-Window Burst Guard** (eliminates the `2x` boundary-burst exploit of fixed-window rate limiters in `O(1)` memory).
* **Enumeration & BOLA Auto-Quarantine** (detects `401`/`403`/`404` probing storms and escalates quarantine durations `4x` on repeat strikes).
* **Memory-Exhaustion DDoS Resistance & GDPR Telemetry** (`BoundedTtlStore` + daily-salted `SHA-256` `PrivacyIpHasher`).

### Module 2 — Cost-Weighted Token Buckets, Shared-Wi-Fi Immunity & Stolen-Session DLP
* **Continuous-Refill Token Bucket (`TokenBucketStore`)**: assigns custom token `cost` weights per route plus dedicated route buckets for public signup/lead forms.
* **Shared-IP NAT Immunity (`ActorTier.TRUSTED`)**: cryptographically verified professionals (`ROLE_DOCTOR`, `ROLE_ADMIN`, Enterprise SaaS tiers) bypass shared-IP NAT quarantines (e.g. shared hospital/clinic Wi-Fi).
* **Anti-Exfiltration DLP & Surgical Session Revocation (`DistinctResourceTracker` + `RevokedSessionStore`)**: tracks distinct protected records accessed per session window and revokes stolen token SHA-256 fingerprints (`HTTP 401 SESSION_REVOKED`) while alerting both the user and platform admins.

### Module 3 — Zero-CAPTCHA Form & Browser Armor
* **Invisible Form Bot Armor (`FormShield` / `createFormShield`)**: blocks headless spam bots via decoy honeypot fields + HMAC-SHA256 signed render-timestamp tokens (`ost1.<ts>.<mac>`).
* **Offensive Scanner Signature Trap & W3C `Sec-Fetch-Site` CSRF Guard** (`sqlmap`, `nikto`, `nuclei`, `zgrab`, `masscan`, `gobuster`, `acunetix`, `nessus`).

### Module 4 — AI Prompt-Injection, Unicode Smuggling & Denial-of-Wallet Shield
* **Prompt-Injection & ASCII-Smuggling Guard (`AiPromptShield` / `createAiPromptShield`)**: strips invisible Unicode Tag block `U+E0000..U+E007F`, detects EN/IT jailbreaks & special-token breakouts, and wraps untrusted third-party inputs in Microsoft **Spotlighting** cryptographic boundary markers.
* **Denial-of-Wallet Circuit Breaker (`AiWalletShield` / `createAiWalletShield`)**: enforces Per-Actor Daily Caps and a Global Daily Hard Kill-Switch in micro-currency precision (`1 EUR/USD = 1_000_000 micros`).

### Module 5 — Commercial Control Plane, Live Lockdown & GDPR Art. 32 Attestation
* **Zero-Downtime Policy Hot-Swap & Under-Attack Lockdown (`ControlPlaneManager` / `createControlPlaneManager`)**: switch `OBSERVE` <-> `ENFORCE` live without restarting, toggle 1-click **Under-Attack Lockdown** (`4x` tighter anonymous burst limits + forced cross-site CSRF blocking while keeping verified `TRUSTED` professionals unblocked), and manage dynamic IP Allowlists & Manual Quarantines.
* **0–100 Security Posture Score & Non-Destructive 5-Ring Self-Test**: verifies all 5 defense rings against isolated synthetic attack vectors with microsecond latency measurements.
* **Cryptographically Sealed GDPR Art. 25/32, NIS2 & OWASP API/LLM Top-10 Audit Report**: generates an executive Markdown/PDF-printable attestation document sealed with a verifiable `SHA-256` digest, plus HMAC-SHA256 authenticated Cloud Control Plane heartbeat sync (`ControlPlaneSyncClient`).

## Build & Test

```bash
# Java 21+ (Core + Spring Boot 3.x / 4.x Starter)
mvn -B -ntp -s settings-maven-central.xml clean install

# TypeScript / Next.js 15 & 16
cd packages/nextjs && npm test && npm run build
```
