package io.openshield.core;

import io.openshield.core.internal.BoundedTtlStore;
import io.openshield.core.telemetry.CompromisedSessionEvent;
import io.openshield.core.telemetry.SecurityEvent;
import io.openshield.core.telemetry.SecurityEventType;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class ShieldEngineTest {

    static final class MutableClock extends Clock {
        private Instant current;

        MutableClock(Instant initial) {
            this.current = initial;
        }

        void advanceSeconds(long seconds) {
            this.current = this.current.plus(Duration.ofSeconds(seconds));
        }

        void advanceMillis(long millis) {
            this.current = this.current.plusMillis(millis);
        }

        @Override
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return current;
        }
    }

    @Test
    void honeypotTrapImmediatelyQuarantinesAttackerAndBlocksSubsequentValidRoutes() {
        MutableClock clock = new MutableClock(Instant.parse("2026-12-29T12:00:00Z"));
        List<SecurityEvent> events = new ArrayList<>();
        ShieldConfig config = ShieldConfig.builder()
                .honeypotBanSeconds(3600)
                .privacySaltSeed("test-seed")
                .build();
        ShieldEngine engine = new ShieldEngine(config, events::add, clock);

        // 1. Scanner hits /.env with sensitive query string -> blocked and quarantined
        ShieldDecision trapHit = engine.evaluateRequest(
                ShieldRequestContext.anonymous("GET", "/.env?leak=secret_token\r\nInjected:1", "198.51.100.42"));
        assertFalse(trapHit.allowed());
        assertEquals(BlockReason.HONEYPOT_TRAP, trapHit.reason());
        assertEquals(403, trapHit.httpStatus());
        assertEquals(3600L, trapHit.retryAfterSeconds());

        // Verify GDPR anonymization and query/CRLF stripping in telemetry
        assertEquals(1, events.size());
        SecurityEvent event = events.getFirst();
        assertEquals(SecurityEventType.HONEYPOT_TRIGGERED, event.type());
        assertTrue(event.actorHash().startsWith("act_"));
        assertFalse(event.actorHash().contains("198.51.100.42"));
        assertEquals("/.env", event.sanitizedPath());

        // 2. Same IP now requests a legitimate public route -> immediately dropped as QUARANTINED
        clock.advanceSeconds(10);
        ShieldDecision followUp = engine.evaluateRequest(
                ShieldRequestContext.anonymous("GET", "/api/v1/public/items", "198.51.100.42"));
        assertFalse(followUp.allowed());
        assertEquals(BlockReason.QUARANTINED, followUp.reason());
        assertEquals(3590L, followUp.retryAfterSeconds());

        // 3. Different legitimate user IP is completely unaffected
        ShieldDecision legitUser = engine.evaluateRequest(
                ShieldRequestContext.anonymous("GET", "/api/v1/public/items", "203.0.113.7"));
        assertTrue(legitUser.allowed());

        // 4. Snapshot exposes live counters and recent anonymized events
        var snapshot = engine.snapshot();
        assertEquals(3L, snapshot.totalRequestsEvaluated());
        assertEquals(2L, snapshot.totalThreatsFlagged());
        assertEquals(2L, snapshot.totalRequestsBlocked());
        assertEquals(1L, snapshot.countsByReason().get(BlockReason.HONEYPOT_TRAP));
        assertEquals(1L, snapshot.countsByReason().get(BlockReason.QUARANTINED));
        assertEquals(1, snapshot.recentEvents().size());
    }

    @Test
    void honeypotCatchesPercentEncodedObfuscationPathTraversalAndBackupExtensions() {
        MutableClock clock = new MutableClock(Instant.parse("2026-12-29T12:00:00Z"));
        ShieldEngine engine = new ShieldEngine(ShieldConfig.defaults(), event -> {
        }, clock);

        // Single & double encoded /.env and traversal tricks
        assertFalse(engine.evaluateRequest(
                ShieldRequestContext.anonymous("GET", "/%2eenv", "198.51.100.1")).allowed());
        assertFalse(engine.evaluateRequest(
                ShieldRequestContext.anonymous("GET", "///WP-LOGIN.PHP", "198.51.100.2")).allowed());
        assertFalse(engine.evaluateRequest(
                ShieldRequestContext.anonymous("GET", "/ dump.sql".replace(" ", ""), "198.51.100.3")).allowed());

        ShieldDecision traversal = engine.evaluateRequest(
                ShieldRequestContext.anonymous("GET", "/actuator/health/%2e%2e/%2e%2e/etc/passwd", "198.51.100.4"));
        assertFalse(traversal.allowed());
        assertEquals(BlockReason.PATH_TRAVERSAL, traversal.reason());
    }

    @Test
    void slidingWindowPreventsTwoTimesFixedWindowBoundaryExploit() {
        // Start at 00:00:09.000 (90% into the first 10-second window [0s..10s))
        MutableClock clock = new MutableClock(Instant.ofEpochMilli(9_000L));
        ShieldConfig config = ShieldConfig.builder()
                .preAuthBurstMaxRequests(10)
                .preAuthBurstWindowSeconds(10)
                .build();
        ShieldEngine engine = new ShieldEngine(config, event -> {
        }, clock);

        // Attacker fires 10 requests at t=9.0s (all allowed, fills window 0)
        for (int i = 0; i < 10; i++) {
            assertTrue(engine.evaluateRequest(
                    ShieldRequestContext.anonymous("GET", "/api/items", "192.0.2.55")).allowed());
        }

        // Advance just 2.0 seconds to t=11.0s (10% into window 1: previous weight = 0.9 -> 10 * 0.9 = 9.0)
        // A naive fixed-window limiter would allow 10 MORE requests here (20 req in 2s!).
        // Sliding window allows only 1 request (9.0 + 1 <= 10), then blocks the 2nd!
        clock.advanceMillis(2_000L);
        assertTrue(engine.evaluateRequest(
                ShieldRequestContext.anonymous("GET", "/api/items", "192.0.2.55")).allowed());

        ShieldDecision burstBlocked = engine.evaluateRequest(
                ShieldRequestContext.anonymous("GET", "/api/items", "192.0.2.55"));
        assertFalse(burstBlocked.allowed());
        assertEquals(BlockReason.PRE_AUTH_BURST, burstBlocked.reason());
        assertEquals(429, burstBlocked.httpStatus());

        // Once the window fully passes without further flooding, user recovers cleanly (not permanently banned)
        clock.advanceSeconds(15);
        assertTrue(engine.evaluateRequest(
                ShieldRequestContext.anonymous("GET", "/api/items", "192.0.2.55")).allowed());
    }

    @Test
    void enumerationAutoQuarantineTriggersAndEscalatesFourFoldOnRepeatOffenders() {
        MutableClock clock = new MutableClock(Instant.parse("2026-12-29T14:00:00Z"));
        ShieldConfig config = ShieldConfig.builder()
                .autoQuarantineMaxErrors(5)
                .autoQuarantineWindowSeconds(30)
                .autoQuarantineBaseBanSeconds(60)
                .autoQuarantineMaxBanSeconds(3600)
                .build();
        ShieldEngine engine = new ShieldEngine(config, event -> {
        }, clock);

        // Strike 1: Authenticated user probes 5 forbidden/missing patient IDs
        for (int i = 1; i <= 5; i++) {
            ShieldRequestContext ctx = new ShieldRequestContext("GET", "/api/v1/records/" + i, "198.51.100.88", "user-uuid-1");
            assertTrue(engine.evaluateRequest(ctx).allowed());
            engine.recordResponseStatus(ctx, 403);
        }

        // Next request is quarantined for baseBanSeconds (60s), even if attacker drops auth token on same IP!
        ShieldDecision strike1Block = engine.evaluateRequest(
                ShieldRequestContext.anonymous("GET", "/api/v1/public/search", "198.51.100.88"));
        assertFalse(strike1Block.allowed());
        assertEquals(BlockReason.QUARANTINED, strike1Block.reason());
        assertEquals(60L, strike1Block.retryAfterSeconds());
        assertEquals(1, strike1Block.strikeCount());

        // Wait 61 seconds for first quarantine to expire
        clock.advanceSeconds(61);
        assertTrue(engine.evaluateRequest(
                new ShieldRequestContext("GET", "/api/v1/records/ok", "198.51.100.88", "user-uuid-1")).allowed());

        // Strike 2: Attacker resumes probing 5 more records -> escalated 4x ban (240 seconds!)
        for (int i = 10; i < 15; i++) {
            ShieldRequestContext ctx = new ShieldRequestContext("GET", "/api/v1/records/" + i, "198.51.100.88", "user-uuid-1");
            engine.recordResponseStatus(ctx, 404);
        }

        ShieldDecision strike2Block = engine.evaluateRequest(
                new ShieldRequestContext("GET", "/api/v1/records/99", "198.51.100.88", "user-uuid-1"));
        assertFalse(strike2Block.allowed());
        assertEquals(240L, strike2Block.retryAfterSeconds());
        assertEquals(2, strike2Block.strikeCount());
    }

    @Test
    void observeModeEmitsTelemetryWithoutDisruptingTraffic() {
        MutableClock clock = new MutableClock(Instant.parse("2026-12-29T15:00:00Z"));
        List<SecurityEvent> events = new ArrayList<>();
        ShieldConfig config = ShieldConfig.builder()
                .mode(ShieldMode.OBSERVE)
                .build();
        ShieldEngine engine = new ShieldEngine(config, events::add, clock);

        ShieldDecision decision = engine.evaluateRequest(
                ShieldRequestContext.anonymous("GET", "/.git/config", "198.51.100.77"));

        assertTrue(decision.allowed(), "OBSERVE mode must never block requests");
        assertTrue(decision.wouldBlockInEnforce(), "OBSERVE mode must flag wouldBlockInEnforce");
        assertEquals(BlockReason.HONEYPOT_TRAP, decision.reason());
        assertEquals(1, events.size());
        assertFalse(events.getFirst().enforced());
    }

    @Test
    void boundedTtlStoreCapsMemoryUnderMillionsOfSpoofedIps() {
        BoundedTtlStore<Integer> store = new BoundedTtlStore<>(256);
        long now = 1_000_000L;
        for (int i = 0; i < 2_500; i++) {
            final int val = i;
            store.compute("10.0." + (i / 256) + "." + (i % 256), now,
                    (k, existing) -> new BoundedTtlStore.ExpiringValue<>(val, now + 60_000L));
        }
        assertTrue(store.estimatedSize() <= 256,
                "Store size must remain strictly bounded: actual=" + store.estimatedSize());
    }

    @Test
    void verifiedTrustedDoctorIsNeverBlockedEvenOnQuarantinedHospitalWifiOrExtremeVolume() {
        MutableClock clock = new MutableClock(Instant.parse("2026-12-30T09:00:00Z"));
        List<SecurityEvent> events = new ArrayList<>();
        ShieldConfig config = ShieldConfig.builder()
                .mode(ShieldMode.ENFORCE)
                .trustedQuotaBehavior(TrustedQuotaBehavior.ALERT_ONLY)
                .trustedTierQuota(new TierQuotaConfig(30, 1.0)) // Low threshold to prove ALERT_ONLY never blocks
                .autoQuarantineMaxErrors(3)
                .build();
        ShieldEngine engine = new ShieldEngine(config, events::add, clock);

        String sharedHospitalWifiIp = "203.0.113.200";

        // 1. A guest/bot on the hospital Wi-Fi hits /.env -> IP 203.0.113.200 is quarantined for 24h!
        assertFalse(engine.evaluateRequest(
                ShieldRequestContext.anonymous("GET", "/.env", sharedHospitalWifiIp)).allowed());

        // 2. Anonymous visitor and standard patient on that Wi-Fi are blocked
        assertFalse(engine.evaluateRequest(
                ShieldRequestContext.anonymous("GET", "/api/v1/public/doctors", sharedHospitalWifiIp)).allowed());
        ShieldRequestContext patientOnSameWifi = new ShieldRequestContext(
                "GET", "/api/v1/booking/slots", sharedHospitalWifiIp, "patient-1", ActorTier.STANDARD);
        assertTrue(engine.evaluatePreAuth(patientOnSameWifi, true).allowed());
        assertFalse(engine.evaluatePostAuthQuota(patientOnSameWifi).decision().allowed());

        // 3. Verified DOCTOR on the EXACT SAME hospital Wi-Fi is 100% immune!
        ShieldRequestContext doctorOnSameWifi = ShieldRequestContext.trusted(
                "GET", "/api/v1/patients", sharedHospitalWifiIp, "doctor-uuid-42");
        assertTrue(engine.evaluatePreAuth(doctorOnSameWifi, true).allowed());
        assertTrue(engine.evaluatePostAuthQuota(doctorOnSameWifi).decision().allowed());

        // 4. Doctor hits 20 consecutive 404s (e.g. deleted Drive files) -> NEVER auto-quarantined!
        for (int i = 0; i < 20; i++) {
            engine.recordResponseStatus(doctorOnSameWifi, 404);
        }
        assertTrue(engine.evaluatePostAuthQuota(doctorOnSameWifi).decision().allowed());

        // 5. Malware hijacks doctor session and fires heavy cost=20 calls -> still NEVER blocks doctor,
        //    but emits TRUSTED_ACTOR_ANOMALY alert for admin visibility!
        events.clear();
        for (int i = 0; i < 5; i++) {
            ShieldEngine.QuotaDecision q = engine.evaluatePostAuthQuota(doctorOnSameWifi, "bulk-read", 20);
            assertTrue(q.decision().allowed(), "TRUSTED doctor with ALERT_ONLY must NEVER be blocked");
        }
        assertTrue(events.stream().anyMatch(e ->
                e.type() == SecurityEventType.TRUSTED_ACTOR_ANOMALY && !e.enforced()));
    }

    @Test
    void tokenBucketEnforcesVariableRouteCostsAndRefillsSmoothlyOverTime() {
        MutableClock clock = new MutableClock(Instant.parse("2026-12-30T10:00:00Z"));
        ShieldConfig config = ShieldConfig.builder()
                .mode(ShieldMode.ENFORCE)
                .routeQuotaRules(List.of(
                        RouteQuotaRule.isolated("public-lead-form", "POST", "/api/v1/public/doctor-requests", 20, 60, 0.1),
                        RouteQuotaRule.weighted("booking-create", "POST", "/api/v1/booking/", 50)
                ))
                .standardTierQuota(new TierQuotaConfig(100, 1.0))
                .build();
        ShieldEngine engine = new ShieldEngine(config, ev -> {
        }, clock);

        // Public lead form allows 3 bursts (60 / 20 = 3), blocks 4th with 429 Retry-After=200s
        ShieldRequestContext leadReq = ShieldRequestContext.anonymous(
                "POST", "/api/v1/public/doctor-requests", "198.51.100.60");
        assertTrue(engine.evaluatePostAuthQuota(leadReq).decision().allowed());
        assertTrue(engine.evaluatePostAuthQuota(leadReq).decision().allowed());
        assertTrue(engine.evaluatePostAuthQuota(leadReq).decision().allowed());

        ShieldEngine.QuotaDecision blockedLead = engine.evaluatePostAuthQuota(leadReq);
        assertFalse(blockedLead.decision().allowed());
        assertEquals(BlockReason.COST_QUOTA_EXCEEDED, blockedLead.decision().reason());
        assertEquals(429, blockedLead.decision().httpStatus());
        assertEquals(200L, blockedLead.decision().retryAfterSeconds());

        // After 200 seconds (200 * 0.1 = 20 tokens refilled), 1 submission succeeds again
        clock.advanceSeconds(200);
        assertTrue(engine.evaluatePostAuthQuota(leadReq).decision().allowed());

        // Weighted route deducts 50 tokens per call from standard patient's 100-token bucket
        ShieldRequestContext bookingReq = new ShieldRequestContext(
                "POST", "/api/v1/booking/create-appointment-request", "198.51.100.61", "patient-99", ActorTier.STANDARD);
        assertEquals(50, engine.evaluatePostAuthQuota(bookingReq).remainingTokens());
        assertEquals(0, engine.evaluatePostAuthQuota(bookingReq).remainingTokens());
        assertFalse(engine.evaluatePostAuthQuota(bookingReq).decision().allowed());
    }

    @Test
    void stolenDoctorSessionScrapingDistinctRecordsOrHittingHoneypotIsKilledWhileFreshReloginWorksImmediately() {
        MutableClock clock = new MutableClock(Instant.parse("2026-12-30T11:00:00Z"));
        List<CompromisedSessionEvent> alerts = new ArrayList<>();
        ShieldConfig config = ShieldConfig.builder()
                .mode(ShieldMode.ENFORCE)
                .trustedQuotaBehavior(TrustedQuotaBehavior.REVOKE_SESSION_AND_ALERT)
                .exfiltrationEnabled(true)
                .exfiltrationWindowSeconds(60)
                .exfiltrationMaxDistinctResources(5)
                .resourceExtractionRules(List.of(
                        new ResourceExtractionRule("patient", "^/api/v1/patients/([a-z0-9-]+)(?:/|$)")
                ))
                .build();
        ShieldEngine engine = new ShieldEngine(config, SecurityEvent -> {
        }, alerts::add, clock);

        // 1. Fast human doctor makes 60 API calls across 3 open patient tabs (p-1, p-2, p-3) -> 0 blocks!
        for (int i = 0; i < 60; i++) {
            String pid = "p-" + ((i % 3) + 1);
            ShieldRequestContext humanTabCall = ShieldRequestContext.trustedSession(
                    "GET", "/api/v1/patients/" + pid + "/notes", "203.0.113.10", "doctor-mario", "sfp_clean_human");
            assertTrue(engine.evaluatePostAuthQuota(humanTabCall).decision().allowed());
        }
        assertTrue(alerts.isEmpty(), "Normal heavy work on 3 patients must never fire compromise alert");

        // 2. Malware steals Token_A ("sfp_stolen_A") and scrapes 6 DISTINCT patient charts in 60s
        for (int p = 1; p <= 5; p++) {
            ShieldRequestContext scrape = ShieldRequestContext.trustedSession(
                    "GET", "/api/v1/patients/victim-" + p, "198.51.100.250", "doctor-mario", "sfp_stolen_A");
            assertTrue(engine.evaluatePostAuthQuota(scrape).decision().allowed());
        }

        // 6th distinct patient triggers instant session kill (401 SESSION_REVOKED) + user/admin alert!
        ShieldRequestContext scrape6 = ShieldRequestContext.trustedSession(
                "GET", "/api/v1/patients/victim-6", "198.51.100.250", "doctor-mario", "sfp_stolen_A");
        ShieldEngine.QuotaDecision killed = engine.evaluatePostAuthQuota(scrape6);
        assertFalse(killed.decision().allowed());
        assertEquals(BlockReason.SESSION_REVOKED, killed.decision().reason());
        assertEquals(401, killed.decision().httpStatus());

        assertEquals(1, alerts.size());
        assertEquals("doctor-mario", alerts.getFirst().actorId());
        assertEquals(BlockReason.EXFILTRATION_VELOCITY_EXCEEDED, alerts.getFirst().triggerReason());
        assertEquals(6, alerts.getFirst().distinctResourcesAccessed());

        // Stolen Token_A is now permanently dead even at Stage 1 Pre-Auth!
        assertFalse(engine.evaluatePreAuth(scrape6, true).allowed());

        // 3. Real Doctor Mario re-authenticates 3 seconds later with Google -> gets fresh Token_B ("sfp_fresh_B") -> works immediately!
        clock.advanceSeconds(3);
        ShieldRequestContext freshRelogin = ShieldRequestContext.trustedSession(
                "GET", "/api/v1/patients/p-1/notes", "203.0.113.10", "doctor-mario", "sfp_fresh_B");
        assertTrue(engine.evaluatePreAuth(freshRelogin, true).allowed());
        assertTrue(engine.evaluatePostAuthQuota(freshRelogin).decision().allowed());

        // 4. If someone touches /.env WITH a doctor's token ("sfp_compromised_trap"), that token is ALSO revoked!
        ShieldRequestContext trapWithDoctorToken = ShieldRequestContext.trustedSession(
                "GET", "/.env", "203.0.113.10", "doctor-mario", "sfp_compromised_trap");
        assertFalse(engine.evaluatePreAuth(trapWithDoctorToken, true).allowed());
        ShieldRequestContext reuseTrapToken = ShieldRequestContext.trustedSession(
                "GET", "/api/v1/patients/p-1", "203.0.113.10", "doctor-mario", "sfp_compromised_trap");
        ShieldDecision revokedAtPreAuth = engine.evaluatePreAuth(reuseTrapToken, true);
        assertFalse(revokedAtPreAuth.allowed());
        assertEquals(BlockReason.SESSION_REVOKED, revokedAtPreAuth.reason());
        assertEquals(401, revokedAtPreAuth.httpStatus());
    }
}
