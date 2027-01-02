# HMAC-SHA256 Cloud Sync & ASPM Wire Contract

Canonical contract between `open-shield` SDKs (`v0.5.0+` / `v1.2.0`) and `openshield-cloud` (`POST /api/v1/sync`).

## 1. HTTP Headers (`POST /api/v1/sync`)

### Outbound Request Headers (SDK → Cloud)

| Header | Example | Rule |
| :--- | :--- | :--- |
| `Content-Type` | `application/json; charset=utf-8` | Max body `256 KiB` (`262_144` bytes) |
| `X-OpenShield-Project` | `medflow-prod` | Lowercase alphanumeric + `-`/`_` (`3–48` chars); must match body `projectId` if present (`400 PROJECT_ID_MISMATCH`) |
| `X-OpenShield-Key` | `osk_live_<32hex>` | Constant-time verified against tenant `apiKey` |
| `X-OpenShield-Timestamp` | `1767119700` | UTC epoch seconds; rejected outside `±300s` |
| `X-OpenShield-Signature` | `sha256=<64hex>` | `HMAC-SHA256(hmacSecret, "${timestamp}.${rawBody}")` |

### Inbound Response Headers (Cloud → SDK, `v1.2.0`)

| Header | Example | Rule |
| :--- | :--- | :--- |
| `X-OpenShield-Response-Timestamp` | `1767119701` | UTC epoch seconds; rejected outside `±300s` |
| `X-OpenShield-Response-Signature` | `sha256=<64hex>` | `HMAC-SHA256(hmacSecret, "${responseTimestamp}.${projectIdLower}.${rawResponseBody}")`; strictly verified whenever present, required when `requireSignedResponses=true` |

## 2. Outbound Heartbeat Request Body (`IncomingHeartbeatPayload`)

```json
{
  "sdkVersion": "0.8.1",
  "runtime": "java-spring-boot | nextjs-typescript",
  "projectId": "medflow-prod",
  "instanceId": "inst_a1b2c3d4e5f6",
  "sentAt": "2026-12-30T18:30:00Z",
  "appliedPolicyVersion": 6,
  "posture": {
    "score": 100,
    "grade": "A+",
    "activeMode": "ENFORCE",
    "underAttackLockdown": false,
    "allowlistedIpCount": 1,
    "aiGlobalSpentTodayMicros": 3420000,
    "aiGlobalDailyLimitMicros": 15000000
  },
  "metrics": {
    "totalRequestsEvaluated": 48920,
    "totalThreatsFlagged": 312,
    "totalRequestsBlocked": 312,
    "countsByReason": {
      "HONEYPOT_TRAP": 140,
      "OFFENSIVE_SCANNER_UA": 98,
      "AI_PROMPT_INJECTION": 12,
      "SESSION_REVOKED": 1
    }
  },
  "recentEvents": [
    {
      "timestamp": "2026-12-30T18:29:45Z",
      "type": "HONEYPOT_HIT",
      "reason": "HONEYPOT_TRAP",
      "enforced": true,
      "actorHash": "act_8f31c90a4d12e77b",
      "method": "GET",
      "sanitizedPath": "/.env",
      "strikeCount": 1,
      "banDurationSeconds": 86400
    }
  ],
  "gapFindings": [
    {
      "id": "csrf-sec-fetch-site-disabled",
      "severity": "MEDIUM",
      "category": "CSRF",
      "title": "W3C Sec-Fetch-Site cross-site mutation guard is disabled",
      "affectedRoute": "global",
      "remediation": "Set openshield.browser.block-cross-site-mutations=true..."
    }
  ]
}
```

## 3. Inbound Cloud Response Body (`RemoteFleetPolicy`)

```json
{
  "accepted": true,
  "projectId": "medflow-prod",
  "policyVersion": 7,
  "recommendedSyncSeconds": 10,
  "serverTime": "2026-12-30T18:30:00.120Z",
  "desiredPolicy": {
    "mode": "enforce",
    "underAttackLockdown": false,
    "allowlistedIps": ["198.51.100.12"],
    "quarantinedIps": [
      { "ip": "203.0.113.88", "banSeconds": 86400, "reason": "nuclei-scanner-wave" }
    ],
    "pardonedActorHashes": ["act_8f31c90a4d12e77b"],
    "quarantinedActorHashes": [
      {
        "actorHash": "act_7d41e90b33a18c02",
        "banSeconds": 7200,
        "expiresAtEpochSeconds": 1767126900,
        "reason": "sentinel-multi-pod-bola"
      }
    ],
    "temporaryRouteRules": [
      {
        "id": "srr_a1b2c3d4",
        "method": "POST",
        "pathPrefix": "/api/v1/auth/login",
        "maxRequests": 6,
        "windowSeconds": 60,
        "expiresAtEpochSeconds": 1767121500,
        "reason": "sentinel-credential-stuffing"
      }
    ]
  }
}
```

## 4. Built-in ASPM `SecurityGapFinding` Categories

- `MODE`: `shield-mode-observe` (`HIGH`)
- `BOLA`: `bola-detector-disabled` (`HIGH`), `bola-no-ownership-resolver` (`LOW`)
- `CSRF`: `csrf-sec-fetch-site-disabled` (`MEDIUM`)
- `DLP`: `dlp-uncovered-<n>` (`HIGH`) — parameterized sensitive entity route missing from `exfiltration.patterns`
- `QUOTA`: `public-mutation-unthrottled-<n>` (`MEDIUM`) — public `POST`/`PUT`/`DELETE` route missing explicit quota rule
- `AI`: `ai-wallet-unmetered` (`HIGH`) — `/ai/` or `/llm/` route present while `aiGlobalDailyLimitMicros <= 0`
