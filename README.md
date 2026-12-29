# OpenShield (`io.openshield`)

Plug-and-play, zero-latency runtime application security shield for modern SaaS portals and APIs.

## Architecture

* **`openshield-core`** — Pure Java 21+ security decision engine with **zero runtime dependencies**:
  * **Deception & Honeypot Engine** (`/.env`, `/.git/*`, `/wp-login.php`, `/actuator/heapdump`, `*.sql`, double URL-encoded path traversal `..` / `%2e%2e`).
  * **Lock-Free Sliding-Window Burst Guard** (eliminates the `2x` boundary-burst exploit of fixed-window rate limiters in `O(1)` memory).
  * **Enumeration & BOLA Auto-Quarantine** (detects `401`/`403`/`404` probing storms and escalates quarantine durations `4x` on repeat strikes).
  * **Memory-Exhaustion DDoS Resistance** (`BoundedTtlStore` caps tracked actors in RAM under million-IP spoofed floods).
  * **GDPR-by-Design Telemetry** (`PrivacyIpHasher` anonymizes raw IPs via `SHA-256` with a daily rotating salt and strips query strings / CRLF log injection).
* **`openshield-spring-boot-starter`** — Zero-code Spring Boot 3.x / 4.x Auto-Configuration:
  * Runs ahead of Spring Security (`HIGHEST_PRECEDENCE + 20`) to drop banned IPs and pre-auth floods *before* expensive JWT verification or DB queries.
  * Anti-spoofing client IP extraction (`RIGHTMOST_FORWARDED_FOR` for Cloud Run / Load Balancers, `CLOUDFLARE`, or `DIRECT_REMOTE_ADDR`).
  * Supports `mode: observe` (dry-run shadow telemetry) and `mode: enforce` (RFC-7807 `application/problem+json` blocking).

## Quick Start (Spring Boot)

### 1. Add Dependency

```xml
<dependency>
    <groupId>io.openshield</groupId>
    <artifactId>openshield-spring-boot-starter</artifactId>
    <version>0.1.0-SNAPSHOT</version>
</dependency>
```

### 2. Configure (`application.yml`)

```yaml
openshield:
  enabled: true
  mode: enforce # use "observe" to log attacks without blocking during initial rollout
  ip-strategy: rightmost_forwarded_for
  honeypot:
    enabled: true
    ban-seconds: 86400
    extra-paths:
      - /api/internal/debug-secret
  pre-auth-burst:
    enabled: true
    max-requests: 120
    window-seconds: 10
  auto-quarantine:
    enabled: true
    max-errors: 20
    window-seconds: 30
    base-ban-seconds: 900
    max-ban-seconds: 86400
```

## Build & Test

```bash
mvn -B -ntp -s settings-maven-central.xml clean install
```
