package io.openshield.core;

import io.openshield.core.ai.AiWalletShield;
import io.openshield.core.controlplane.ComplianceAuditReport;
import io.openshield.core.controlplane.ControlPlaneManager;
import io.openshield.core.controlplane.ControlPlaneSyncClient;
import io.openshield.core.controlplane.DiagnosticSelfTestReport;
import io.openshield.core.controlplane.RemoteFleetPolicy;
import io.openshield.core.controlplane.ShieldPostureReport;
import io.openshield.core.privacy.ClientIpResolver;
import io.openshield.core.privacy.PrivacyIpHasher;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;

class Module5ControlPlaneTest {

    @Test
    void supportsLiveRuntimeModeHotSwapUnderAttackLockdownAndIpAllowlist() {
        ShieldEngine engine = new ShieldEngine(
                ShieldConfig.builder()
                        .mode(ShieldMode.OBSERVE)
                        .preAuthBurstMaxRequests(40)
                        .build()
        );

        // In OBSERVE mode, /.env is observed (allowed=true, wouldBlock=true)
        ShieldDecision observed = engine.evaluateRequest(
                ShieldRequestContext.anonymous("GET", "/.env", "198.51.100.70")
        );
        assertTrue(observed.allowed());
        assertTrue(observed.wouldBlockInEnforce());

        // Hot-swap runtime mode to ENFORCE -> same quarantined IP is now actively blocked 403!
        engine.setRuntimeMode(ShieldMode.ENFORCE);
        assertEquals(ShieldMode.ENFORCE, engine.currentMode());
        assertEquals(ShieldMode.ENFORCE, engine.snapshot().mode());
        assertFalse(engine.evaluateRequest(
                ShieldRequestContext.anonymous("GET", "/api/public", "198.51.100.70")).allowed());

        // Allowlisting an office/partner IP clears its ban and bypasses pre-auth burst
        engine.allowlistIp("198.51.100.70");
        assertTrue(engine.isAllowlistedIp("198.51.100.70"));
        assertTrue(engine.evaluateRequest(
                ShieldRequestContext.anonymous("GET", "/api/public", "198.51.100.70")).allowed());

        // Manual quarantine on a hostile IP blocks immediately, and pardonByActorHash clears it without raw IP!
        engine.manualQuarantineIp("203.0.113.200", 3600L, "botnet-c2");
        assertFalse(engine.evaluateRequest(
                ShieldRequestContext.anonymous("GET", "/api/public", "203.0.113.200")).allowed());
        String latestActorHash = engine.snapshot().recentEvents().getFirst().actorHash();
        assertTrue(engine.pardonByActorHash(latestActorHash));
        assertTrue(engine.evaluateRequest(
                ShieldRequestContext.anonymous("GET", "/api/public", "203.0.113.200")).allowed());

        // Under-Attack Lockdown tightens anonymous pre-auth burst 4x (40 -> 10), while TRUSTED passes
        engine.setUnderAttackLockdown(true);
        for (int i = 0; i < 10; i++) {
            assertTrue(engine.evaluateRequest(
                    ShieldRequestContext.anonymous("GET", "/api/public", "198.51.100.88")).allowed());
        }
        ShieldDecision lockedBurst = engine.evaluateRequest(
                ShieldRequestContext.anonymous("GET", "/api/public", "198.51.100.88")
        );
        assertFalse(lockedBurst.allowed());
        assertEquals(BlockReason.PRE_AUTH_BURST, lockedBurst.reason());
    }

    @Test
    void runsIsolated5RingSelfTestComputesPostureScoreAndSealsGdprAuditReport() {
        ShieldEngine engine = new ShieldEngine(
                ShieldConfig.builder().mode(ShieldMode.OBSERVE).build()
        );
        AiWalletShield wallet = new AiWalletShield(330_000L, 2_750_000L, 2_500_000L, 15_000_000L, 512, Clock.systemUTC());
        ControlPlaneSyncClient client = new ControlPlaneSyncClient(
                "https://cloud.openshield.io/api/v1/sync",
                "acme-saas-prod",
                "osk_test",
                "hmac-secret-123"
        );
        ControlPlaneManager manager = new ControlPlaneManager(engine, wallet, client, true, Clock.systemUTC());

        // 1. Posture in OBSERVE -> 92/100 (Grade A), switching to ENFORCE -> 100/100 (Grade A+)
        ShieldPostureReport observePosture = manager.evaluatePosture();
        assertEquals(92, observePosture.score());
        assertEquals("A", observePosture.grade());
        assertEquals(5, observePosture.rings().size());
        assertFalse(observePosture.recommendations().isEmpty());

        engine.setRuntimeMode(ShieldMode.ENFORCE);
        ShieldPostureReport enforcePosture = manager.evaluatePosture();
        assertEquals(100, enforcePosture.score());
        assertEquals("A+", enforcePosture.grade());
        assertTrue(enforcePosture.recommendations().isEmpty());

        // 2. Non-destructive 5-Ring Diagnostic Self-Test passes 5/5 without polluting live engine
        long evalBefore = engine.snapshot().totalRequestsEvaluated();
        DiagnosticSelfTestReport selfTest = manager.runDiagnosticSelfTest();
        assertTrue(selfTest.allPassed());
        assertEquals(5, selfTest.passedCount());
        assertEquals(5, selfTest.totalCount());
        assertEquals(evalBefore, engine.snapshot().totalRequestsEvaluated());

        // 3. GDPR Art. 32 / OWASP Attestation Report includes SHA-256 integrity digest & Markdown
        ComplianceAuditReport report = manager.generateComplianceReport("Acme Cloud Portal");
        assertTrue(report.selfTestVerified());
        assertEquals(100, report.postureScore());
        assertEquals("A+", report.postureGrade());
        assertEquals(64, report.sha256IntegrityDigest().length());
        assertTrue(report.markdownDocument().contains("GDPR (EU 2016/679)"));
        assertTrue(report.markdownDocument().contains(report.sha256IntegrityDigest()));

        // 4. HMAC-SHA256 Control Plane signature verification & Bidirectional Fleet Policy Sync
        String sig = client.computeHmacSignature(1700000000L, "{\"hello\":\"world\"}");
        assertTrue(sig.startsWith("sha256="));
        assertEquals(71, sig.length());

        String heartbeatJson = manager.buildHeartbeatJson();
        assertTrue(heartbeatJson.contains("\"sdkVersion\":\"" + ControlPlaneManager.SDK_VERSION + "\""));
        assertTrue(heartbeatJson.contains("\"projectId\":\"acme-saas-prod\""));

        String cloudResponse = """
                {
                  "accepted": true,
                  "policyVersion": 7,
                  "desiredPolicy": {
                    "mode": "observe",
                    "underAttackLockdown": true,
                    "allowlistedIps": ["198.51.100.10"],
                    "quarantinedIps": [{"ip": "203.0.113.222", "banSeconds": 1800, "reason": "fleet-botnet"}],
                    "pardonedActorHashes": []
                  }
                }
                """;
        RemoteFleetPolicy parsedPolicy = RemoteFleetPolicy.parseFromSyncResponse(cloudResponse);
        assertNotNull(parsedPolicy);
        assertEquals(7L, parsedPolicy.policyVersion());
        assertTrue(manager.applyRemotePolicy(parsedPolicy));
        assertFalse(manager.applyRemotePolicy(parsedPolicy)); // Idempotent on same policyVersion!
        assertEquals(ShieldMode.OBSERVE, engine.currentMode());
        assertTrue(engine.isUnderAttackLockdown());
        assertTrue(engine.isAllowlistedIp("198.51.100.10"));
        engine.setRuntimeMode(ShieldMode.ENFORCE);
        assertFalse(engine.evaluateRequest(
                ShieldRequestContext.anonymous("GET", "/api/public", "203.0.113.222")).allowed());
    }

    @Test
    void enforcesSentinelCrossPodZeroPiiQuarantineMidnightContinuityRouteThrottlesAndRollback() {
        final Instant[] nowHolder = {Instant.parse("2026-12-31T23:55:00Z")};
        Clock mutableClock = new Clock() {
            @Override
            public ZoneOffset getZone() {
                return ZoneOffset.UTC;
            }

            @Override
            public Clock withZone(java.time.ZoneId zone) {
                return this;
            }

            @Override
            public Instant instant() {
                return nowHolder[0];
            }
        };

        // Pod A and Pod B share the same project HMAC secret -> zero-config deterministic fleet privacy seed!
        ShieldEngine podA = new ShieldEngine(ShieldConfig.builder().mode(ShieldMode.ENFORCE).build(), null, mutableClock);
        ShieldEngine podB = new ShieldEngine(ShieldConfig.builder().mode(ShieldMode.ENFORCE).build(), null, mutableClock);
        AtomicInteger anomalySignals = new AtomicInteger(0);
        podA.onAnomalySignal(anomalySignals::incrementAndGet);

        ControlPlaneSyncClient clientA = new ControlPlaneSyncClient(
                "https://openshield-cloud.vercel.app/api/v1/sync", "medflow-prod", "osk_1", "shared-fleet-hmac-secret"
        );
        ControlPlaneSyncClient clientB = new ControlPlaneSyncClient(
                "https://openshield-cloud.vercel.app/api/v1/sync", "medflow-prod", "osk_1", "shared-fleet-hmac-secret"
        );
        ControlPlaneManager managerA = new ControlPlaneManager(podA, null, clientA, true, mutableClock);
        ControlPlaneManager managerB = new ControlPlaneManager(podB, null, clientB, true, mutableClock);

        // 1. Attacker hits /.env on Pod A -> fast-flush signal fires and emits act_<16hex>
        String attackerIp = "198.51.100.240";
        assertFalse(podA.evaluateRequest(ShieldRequestContext.anonymous("GET", "/.env", attackerIp)).allowed());
        assertEquals(1, anomalySignals.get());
        String attackerHash = podA.snapshot().recentEvents().getFirst().actorHash();
        assertTrue(attackerHash.startsWith("act_"));

        // 2. Sentinel pushes Zero-PII actorHash quarantine + surgical route throttle + protected path attempt to Pod B
        long expiresEpoch = nowHolder[0].plusSeconds(3600).getEpochSecond();
        String sentinelSyncResponse = """
                {
                  "accepted": true,
                  "policyVersion": 10,
                  "recommendedSyncSeconds": 10,
                  "desiredPolicy": {
                    "mode": "enforce",
                    "underAttackLockdown": false,
                    "quarantinedActorHashes": [
                      {"actorHash": "%s", "banSeconds": 3600, "expiresAtEpochSeconds": %d, "reason": "sentinel-multi-pod-bola"}
                    ],
                    "temporaryRouteRules": [
                      {"id": "srr_login", "method": "POST", "pathPrefix": "/api/auth/login", "maxRequests": 2, "windowSeconds": 60, "expiresAtEpochSeconds": %d, "reason": "credential-stuffing-wave"},
                      {"id": "srr_health_rejected", "method": "GET", "pathPrefix": "/health", "maxRequests": 2, "windowSeconds": 60, "expiresAtEpochSeconds": %d, "reason": "must-be-ignored"}
                    ]
                  }
                }
                """.formatted(attackerHash, expiresEpoch, expiresEpoch, expiresEpoch);

        RemoteFleetPolicy policy10 = RemoteFleetPolicy.parseFromSyncResponse(sentinelSyncResponse);
        assertNotNull(policy10);
        assertTrue(managerB.applyRemotePolicy(policy10));
        assertEquals(10, managerB.effectiveSyncIntervalSeconds(30));

        // Pod B blocks attackerIp immediately on first contact without ever receiving raw IP!
        ShieldDecision podBBlock = podB.evaluateRequest(
                ShieldRequestContext.anonymous("GET", "/api/invoices/1", attackerIp)
        );
        assertFalse(podBBlock.allowed());
        assertEquals(BlockReason.QUARANTINED, podBBlock.reason());

        // Advance clock across 00:00 UTC midnight salt rotation -> active quarantine remains seamless!
        nowHolder[0] = Instant.parse("2027-01-01T00:05:00Z");
        assertFalse(podB.evaluateRequest(
                ShieldRequestContext.anonymous("GET", "/api/invoices/1", attackerIp)).allowed());

        // TRUSTED hospital doctor on the exact same shared NAT IP bypasses Sentinel quarantine & route throttle!
        ShieldRequestContext doctorOnSharedNat = new ShieldRequestContext(
                "POST", "/api/auth/login", attackerIp, "doc-42", ActorTier.TRUSTED, "sfp_doc42"
        );
        for (int i = 0; i < 5; i++) {
            assertTrue(podB.evaluatePostAuthQuota(doctorOnSharedNat).decision().allowed());
        }

        // Anonymous caller on /api/auth/login is throttled after 2 requests, while /health is hard-protected
        String otherIp = "203.0.113.77";
        assertTrue(podB.evaluateRequest(ShieldRequestContext.anonymous("POST", "/api/auth/login", otherIp)).allowed());
        assertTrue(podB.evaluateRequest(ShieldRequestContext.anonymous("POST", "/api/auth/login", otherIp)).allowed());
        ShieldDecision throttled = podB.evaluateRequest(
                ShieldRequestContext.anonymous("POST", "/api/auth/login", otherIp)
        );
        assertFalse(throttled.allowed());
        assertEquals(429, throttled.httpStatus());
        assertEquals(BlockReason.SENTINEL_ROUTE_THROTTLE, throttled.reason());

        for (int i = 0; i < 10; i++) {
            assertTrue(podB.evaluateRequest(ShieldRequestContext.anonymous("GET", "/health", otherIp)).allowed());
        }

        // In OBSERVE mode, Sentinel directives simulate dry-run (allowed=true, wouldBlockInEnforce=true)
        podB.setRuntimeMode(ShieldMode.OBSERVE);
        ShieldDecision dryRun = podB.evaluateRequest(
                ShieldRequestContext.anonymous("GET", "/api/invoices/1", attackerIp)
        );
        assertTrue(dryRun.allowed());
        assertTrue(dryRun.wouldBlockInEnforce());
        podB.setRuntimeMode(ShieldMode.ENFORCE);

        // 1-Click Rollback from Console clears quarantinedActorHashes & temporaryRouteRules immediately!
        String rollbackResponse = """
                {
                  "accepted": true,
                  "policyVersion": 11,
                  "recommendedSyncSeconds": 30,
                  "desiredPolicy": {
                    "mode": "enforce",
                    "underAttackLockdown": false,
                    "quarantinedActorHashes": [],
                    "temporaryRouteRules": []
                  }
                }
                """;
        assertTrue(managerB.applyRemotePolicy(RemoteFleetPolicy.parseFromSyncResponse(rollbackResponse)));
        assertEquals(30, managerB.effectiveSyncIntervalSeconds(30));
        assertTrue(podB.evaluateRequest(ShieldRequestContext.anonymous("GET", "/api/invoices/1", attackerIp)).allowed());
        assertTrue(podB.evaluateRequest(ShieldRequestContext.anonymous("POST", "/api/auth/login", otherIp)).allowed());
    }

    @Test
    void enforcesControlPlaneSecretAndHttpsGuards128BitSessionFingerprintsPathCapsAndProxyCidrPeeling() {
        // 1. Control Plane refuses remote sync when secret is blank or remote endpoint uses cleartext HTTP
        ControlPlaneSyncClient missingSecret = new ControlPlaneSyncClient(
                "https://cloud.openshield.io/api/v1/sync", "proj", "osk_1", ""
        );
        assertFalse(missingSecret.isConfigured());
        assertThrows(IllegalStateException.class, () -> missingSecret.computeHmacSignature(1700000000L, "{}"));

        ControlPlaneSyncClient insecureHttp = new ControlPlaneSyncClient(
                "http://cloud.openshield.io/api/v1/sync", "proj", "osk_1", "secret-123"
        );
        assertFalse(insecureHttp.isConfigured());

        ControlPlaneSyncClient localhostHttp = new ControlPlaneSyncClient(
                "http://localhost:3000/api/v1/sync", "proj", "osk_1", "secret-123"
        );
        assertTrue(localhostHttp.isConfigured());

        // 2. 128-bit NIST SP 800-107 session token fingerprint parity & 8 KiB DoS ceiling
        String fp = PrivacyIpHasher.fingerprintToken("eyJhbGciOiJIUzI1NiJ9.doctor-session-42");
        assertNotNull(fp);
        assertTrue(fp.matches("^sfp_[0-9a-f]{32}$"));
        assertNull(PrivacyIpHasher.fingerprintToken("x".repeat(8193)));

        // 3. Oversized rawPath (> 4096 chars) is rejected in O(1) before decoding
        ShieldEngine engine = new ShieldEngine(ShieldConfig.defaults());
        ShieldDecision overlongPath = engine.evaluateRequest(
                ShieldRequestContext.anonymous("GET", "/" + "a".repeat(5000), "198.51.100.12")
        );
        assertFalse(overlongPath.allowed());
        assertEquals(BlockReason.PATH_TRAVERSAL, overlongPath.reason());
        assertEquals("excessive-path-length", overlongPath.matchedRule());

        // 4. ClientIpResolver defeats untrusted direct XFF/Cloudflare spoofing, peels internal LB hops, and strips :port
        ClientIpResolver xffResolver = new ClientIpResolver(ClientIpResolver.Strategy.RIGHTMOST_FORWARDED_FOR, null, 2);
        // Untrusted public peer directly hitting server cannot spoof X-Forwarded-For
        assertEquals("198.51.100.77", xffResolver.resolve("1.1.1.1, 8.8.8.8", null, "198.51.100.77"));
        // Trusted local/K8s peer: peels internal LB 10.244.0.5, strips :54321 port, ignores forged leftmost 1.1.1.1
        assertEquals("203.0.113.42", xffResolver.resolve("1.1.1.1, 203.0.113.42:54321, 10.244.0.5", null, "127.0.0.1"));
        // Dual-stack IPv4-mapped IPv6 canonicalization
        assertEquals("203.0.113.42", xffResolver.resolve(null, null, "::ffff:203.0.113.42"));
        assertEquals("2001:db8::1", xffResolver.resolve("[2001:db8::1]:8443", null, "10.0.0.1"));
        assertEquals("10.0.0.1", xffResolver.resolve(":::::", null, "10.0.0.1"));

        ClientIpResolver cfResolver = new ClientIpResolver(ClientIpResolver.Strategy.CLOUDFLARE, List.of("10.0.0.0/8"), 2);
        // Direct untrusted non-Cloudflare peer cannot forge CF-Connecting-IP
        assertEquals("198.51.100.77", cfResolver.resolve(null, "1.2.3.4", "198.51.100.77"));
        // Official Cloudflare edge CIDR peer (104.16.10.5) is trusted for CF-Connecting-IP
        assertEquals("203.0.113.88", cfResolver.resolve(null, "203.0.113.88", "104.16.10.5"));
    }
}
