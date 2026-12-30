# OpenShield (`io.openshield` / `@openshield/nextjs`) — v0.2.0

Plug-and-play, zero-latency runtime application security shield for modern SaaS portals and APIs.

## Modules Included

### Module 1 — Perimeter Deception, Pre-Auth Burst & Auto-Quarantine
* **Deception & Honeypot Engine** (`/.env`, `/.git/*`, `/wp-login.php`, `/actuator/heapdump`, `*.sql`, double URL-encoded path traversal `..` / `%2e%2e`).
* **Lock-Free Sliding-Window Burst Guard** (eliminates the `2x` boundary-burst exploit of fixed-window rate limiters in `O(1)` memory).
* **Enumeration & BOLA Auto-Quarantine** (detects `401`/`403`/`404` probing storms and escalates quarantine durations `4x` on repeat strikes).
* **Memory-Exhaustion DDoS Resistance** (`BoundedTtlStore` caps tracked actors in RAM under million-IP spoofed floods).
* **GDPR-by-Design Telemetry** (`PrivacyIpHasher` anonymizes raw IPs via `SHA-256` with a daily rotating salt and strips query strings / CRLF log injection).

### Module 2 — Cost-Weighted Token Buckets & Cryptographic Trusted-Tier Immunity
* **Continuous-Refill Token Bucket (`TokenBucketStore`)**: assigns custom token `cost` weights per route (via YAML `openshield.quotas.routes` or Java `@ShieldQuota(name = "...", cost = 30)`) plus optional isolated route buckets for public signup/lead forms.
* **Trusted-Tier Zero-Block Guarantee (`ActorTier.TRUSTED` + `ALERT_ONLY`)**:
  * Cryptographically verified professionals (`ROLE_DOCTOR`, `ROLE_ADMIN`, Enterprise SaaS tiers) bypass shared-IP NAT quarantines (e.g. shared hospital/clinic Wi-Fi) and enumeration bans.
  * `trusted-quota-behavior: alert_only` guarantees **0% false-positive blocks** on trusted human professionals while emitting `TRUSTED_ACTOR_ANOMALY` telemetry if a compromised session exhibits malware-level scraping volume.

## Build & Test

```bash
mvn -B -ntp -s settings-maven-central.xml clean install
```
