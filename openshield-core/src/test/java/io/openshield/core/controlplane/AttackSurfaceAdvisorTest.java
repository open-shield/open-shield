package io.openshield.core.controlplane;

import io.openshield.core.ResourceExtractionRule;
import io.openshield.core.RouteQuotaRule;
import io.openshield.core.ShieldConfig;
import io.openshield.core.ShieldEngine;
import io.openshield.core.ShieldMode;
import io.openshield.core.ai.AiWalletShield;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class AttackSurfaceAdvisorTest {

    @Test
    void detectsUncoveredDlpEntitiesUnthrottledPublicMutationsDisabledBolaAndCsrf() {
        ShieldConfig config = ShieldConfig.builder()
                .mode(ShieldMode.ENFORCE)
                .exfiltrationEnabled(true)
                .resourceExtractionRules(List.of(
                        new ResourceExtractionRule("patient", "^/api/v1/patients/([0-9a-f-]+)(?:/|$)")
                ))
                .routeQuotaRules(List.of(
                        new RouteQuotaRule("booking", "POST", "/api/v1/booking/", 15, null)
                ))
                .build();

        ShieldEngine engine = new ShieldEngine(config);
        AiWalletShield wallet = new AiWalletShield(330_000L, 2_750_000L, 2_500_000L, 15_000_000L, 10_000, Clock.systemUTC());
        ControlPlaneManager manager = new ControlPlaneManager(engine, wallet, null, true, Clock.systemUTC());

        manager.registerAttackSurface(
                List.of(
                        new AttackSurfaceAdvisor.DiscoveredEndpoint("GET", "/api/v1/patients/{id}"),
                        new AttackSurfaceAdvisor.DiscoveredEndpoint("GET", "/api/v1/doctor/invoicing/invoices/{id}"),
                        new AttackSurfaceAdvisor.DiscoveredEndpoint("POST", "/api/v1/public/consents/{token}/otp"),
                        new AttackSurfaceAdvisor.DiscoveredEndpoint("POST", "/api/v1/booking/create")
                ),
                false, // bola disabled
                false,
                false  // csrf disabled
        );

        List<SecurityGapFinding> gaps = manager.evaluateGapFindings();
        assertTrue(gaps.stream().anyMatch(g -> g.category().equals("DLP") && g.affectedRoute().contains("/invoices/{id}")));
        assertFalse(gaps.stream().anyMatch(g -> g.category().equals("DLP") && g.affectedRoute().contains("/patients/{id}")));
        assertTrue(gaps.stream().anyMatch(g -> g.category().equals("QUOTA") && g.affectedRoute().contains("/public/consents/")));
        assertFalse(gaps.stream().anyMatch(g -> g.category().equals("QUOTA") && g.affectedRoute().contains("/booking/")));
        assertTrue(gaps.stream().anyMatch(g -> g.id().equals("bola-detector-disabled")));
        assertTrue(gaps.stream().anyMatch(g -> g.id().equals("csrf-sec-fetch-site-disabled")));

        // Posture score visibly reflects open gaps and heartbeat JSON carries gapFindings
        ShieldPostureReport posture = manager.evaluatePosture();
        assertTrue(posture.score() < 100);
        String heartbeat = manager.buildHeartbeatJson();
        assertTrue(heartbeat.contains("\"gapFindings\":["));
        assertTrue(heartbeat.contains("bola-detector-disabled"));
    }

    @Test
    void reportsZeroHighOrMediumGapsWhenAttackSurfaceIsFullyHardened() {
        ShieldConfig config = ShieldConfig.builder()
                .mode(ShieldMode.ENFORCE)
                .exfiltrationEnabled(true)
                .resourceExtractionRules(List.of(
                        new ResourceExtractionRule("patient", "^/api/v1/patients/([0-9a-f-]+)(?:/|$)"),
                        new ResourceExtractionRule("invoice", "^/api/v1/doctor/invoicing/invoices/([0-9a-f-]+)(?:/|$)")
                ))
                .routeQuotaRules(List.of(
                        new RouteQuotaRule("consents", "POST", "/api/v1/public/consents/", 15, null)
                ))
                .build();

        ShieldEngine engine = new ShieldEngine(config);
        AiWalletShield wallet = new AiWalletShield(330_000L, 2_750_000L, 2_500_000L, 15_000_000L, 10_000, Clock.systemUTC());
        ControlPlaneManager manager = new ControlPlaneManager(engine, wallet, null, true, Clock.systemUTC());

        manager.registerAttackSurface(
                List.of(
                        new AttackSurfaceAdvisor.DiscoveredEndpoint("GET", "/api/v1/patients/{id}"),
                        new AttackSurfaceAdvisor.DiscoveredEndpoint("GET", "/api/v1/doctor/invoicing/invoices/{id}"),
                        new AttackSurfaceAdvisor.DiscoveredEndpoint("POST", "/api/v1/public/consents/{token}/otp")
                ),
                true,
                true,
                true
        );

        assertTrue(manager.evaluateGapFindings().isEmpty());
        assertEquals(100, manager.evaluatePosture().score());
    }
}
