package io.openshield.core;

import io.openshield.core.ai.AiWalletShield;
import io.openshield.core.controlplane.ComplianceAuditReport;
import io.openshield.core.controlplane.ControlPlaneManager;
import io.openshield.core.controlplane.ControlPlaneSyncClient;
import io.openshield.core.controlplane.DiagnosticSelfTestReport;
import io.openshield.core.controlplane.RemoteFleetPolicy;
import io.openshield.core.controlplane.ShieldPostureReport;
import org.junit.jupiter.api.Test;

import java.time.Clock;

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
}
