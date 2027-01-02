package io.openshield.core;

import io.openshield.core.ai.AiWalletShield;
import io.openshield.core.controlplane.ControlPlaneManager;
import io.openshield.core.controlplane.ControlPlaneSyncClient;
import io.openshield.core.controlplane.RemoteFleetPolicy;
import io.openshield.core.form.FormShield;
import io.openshield.core.internal.BoundedTtlStore;
import io.openshield.core.privacy.ClientIpResolver;
import io.openshield.core.privacy.PrivacyIpHasher;
import io.openshield.core.telemetry.EngineHealthMetrics;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Comprehensive verification suite for OpenShield v1.2.0 covering:
 * T1 (BoundedTtlStore multi-thread capacity invariant),
 * T2 (AI Wallet idempotent settlement & release),
 * T3 (ClientIpResolver fail-closed peer gate),
 * T4 (RFC 5952 IPv6 canonicalization),
 * T5 (AI Wallet UTC midnight rollover concurrency & cross-midnight settle),
 * T6 (hash-bounded actor/resource keys),
 * T7 (Control Plane response HMAC signing & tenant/policy validation),
 * T8 (shared cross-language conformance vectors from spec/conformance-vectors.json).
 */
class CrossLanguageConformanceAndHardeningTest {

    private static final class MutableClock extends Clock {
        private final AtomicLong epochMillis;

        MutableClock(Instant start) {
            this.epochMillis = new AtomicLong(start.toEpochMilli());
        }

        void setInstant(Instant instant) {
            epochMillis.set(instant.toEpochMilli());
        }

        void advanceMillis(long delta) {
            epochMillis.addAndGet(delta);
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
            return Instant.ofEpochMilli(epochMillis.get());
        }
    }

    @Test
    void t1_boundedTtlStoreStrictlyEnforcesMaxEntriesUnderHeavyMultiThreadFlood() throws Exception {
        final int maxEntries = 256;
        final int threadCount = 24;
        final int opsPerThread = 2_000;
        BoundedTtlStore<Integer> store = new BoundedTtlStore<>(maxEntries);

        ExecutorService pool = Executors.newFixedThreadPool(threadCount + 1);
        CountDownLatch startGate = new CountDownLatch(1);
        AtomicBoolean done = new AtomicBoolean(false);
        AtomicInteger maxObservedSize = new AtomicInteger(0);
        List<Future<?>> futures = new ArrayList<>();

        // Continuous observer asserting size() <= maxEntries throughout the flood
        futures.add(pool.submit(() -> {
            while (!done.get()) {
                int sz = store.estimatedSize();
                maxObservedSize.accumulateAndGet(sz, Math::max);
                assertTrue(sz <= maxEntries, "Observed size " + sz + " exceeded maxEntries " + maxEntries);
            }
        }));

        for (int t = 0; t < threadCount; t++) {
            final int tid = t;
            futures.add(pool.submit(() -> {
                try {
                    startGate.await();
                    long baseNow = 1_798_800_000_000L;
                    for (int i = 0; i < opsPerThread; i++) {
                        final int val = i;
                        String key = "flood:" + tid + ":" + i;
                        long now = baseNow + (i * 5L);
                        store.compute(key, now, (k, existing) ->
                                new BoundedTtlStore.ExpiringValue<>(val, now + 60_000L));
                        if ((i & 7) == 0) {
                            store.getIfPresent("flood:" + tid + ":" + Math.max(0, i - 3), now);
                        }
                        if ((i & 31) == 0) {
                            store.remove("flood:" + tid + ":" + Math.max(0, i - 10));
                        }
                        int sz = store.estimatedSize();
                        maxObservedSize.accumulateAndGet(sz, Math::max);
                        assertTrue(sz <= maxEntries, "Worker observed size " + sz + " > " + maxEntries);
                    }
                } catch (InterruptedException ie) {
                    Thread.currentThread().interrupt();
                    fail("Interrupted during stress test");
                }
            }));
        }

        startGate.countDown();
        for (int i = 1; i < futures.size(); i++) {
            futures.get(i).get(30, TimeUnit.SECONDS);
        }
        done.set(true);
        futures.get(0).get(5, TimeUnit.SECONDS);
        pool.shutdownNow();

        assertTrue(store.estimatedSize() <= maxEntries);
        assertEquals(store.estimatedSize(), store.backingMapSize(),
                "reservedSlots must match exact ConcurrentHashMap size at quiescence (zero drift)");
        assertTrue(store.backingMapSize() <= maxEntries);
        assertTrue(maxObservedSize.get() <= maxEntries);
        assertTrue(store.capacityShedEvictions() > 0, "Expected capacity shedding under flood");
        assertTrue(store.totalEvictions() >= store.capacityShedEvictions());
    }

    @Test
    void t2_aiWalletSettlementAndReleaseAreAtomicallyIdempotentUnderConcurrentRetries() throws Exception {
        MutableClock clock = new MutableClock(Instant.parse("2027-01-02T10:00:00Z"));
        AiWalletShield wallet = new AiWalletShield(
                1_000_000L, // 1 micro per input token
                2_000_000L, // 2 micros per output token
                50_000L,
                100_000L,
                512,
                AiWalletShield.DEFAULT_RESERVATION_TTL_MILLIS,
                clock
        );

        // Reserve 1000 in + 4000 max out = 9000 micros
        AiWalletShield.ReservationDecision res = wallet.tryReserve("doctor-1", 1_000, 4_000);
        assertTrue(res.allowed());
        assertNotNull(res.reservationId());
        assertTrue(res.reservationId().startsWith("res_"));
        assertEquals(9_000L, res.reservedMicros());
        assertEquals(9_000L, wallet.globalSpentTodayMicros());

        // 16 concurrent settlement retries with actual usage 1000 in + 500 out = 2000 micros (refund 7000)
        int threads = 16;
        ExecutorService pool = Executors.newFixedThreadPool(threads);
        CountDownLatch gate = new CountDownLatch(1);
        List<Callable<Boolean>> tasks = new ArrayList<>();
        for (int i = 0; i < threads; i++) {
            tasks.add(() -> {
                gate.await();
                return wallet.settleReservation(res.reservationId(), 1_000, 500);
            });
        }
        List<Future<Boolean>> results = new ArrayList<>();
        for (Callable<Boolean> task : tasks) {
            results.add(pool.submit(task));
        }
        gate.countDown();

        int succeeded = 0;
        for (Future<Boolean> f : results) {
            if (Boolean.TRUE.equals(f.get(10, TimeUnit.SECONDS))) {
                succeeded++;
            }
        }
        pool.shutdownNow();

        assertEquals(1, succeeded, "Exactly one concurrent settleReservation must succeed");
        assertEquals(2_000L, wallet.globalSpentTodayMicros(), "Refund must be applied strictly once");
        assertEquals(15L, wallet.duplicateOrExpiredSettlementsIgnored());

        // Release cannot refund an already settled reservation
        assertFalse(wallet.releaseReservation(res.reservationId()));
        assertEquals(2_000L, wallet.globalSpentTodayMicros());

        // Fresh reservation -> release refunds cleanly exactly once
        AiWalletShield.ReservationDecision res2 = wallet.tryReserve("doctor-1", 1_000, 2_000);
        assertTrue(res2.allowed());
        assertEquals(7_000L, wallet.globalSpentTodayMicros());
        assertTrue(wallet.releaseReservation(res2.reservationId()));
        assertEquals(2_000L, wallet.globalSpentTodayMicros());
        assertFalse(wallet.releaseReservation(res2.reservationId()));
        assertFalse(wallet.settleReservation(res2.reservationId(), 100, 100));

        // Expired reservation (> 30 min TTL) fails safe (no double refund; reserved charge stays intact)
        AiWalletShield.ReservationDecision res3 = wallet.tryReserve("doctor-1", 1_000, 1_000);
        assertTrue(res3.allowed());
        assertEquals(5_000L, wallet.globalSpentTodayMicros());
        clock.advanceMillis(AiWalletShield.DEFAULT_RESERVATION_TTL_MILLIS + 60_000L);
        assertFalse(wallet.settleReservation(res3.reservationId(), 100, 100));
        assertEquals(5_000L, wallet.globalSpentTodayMicros());
    }

    @Test
    void t5_aiWalletUtcMidnightRolloverNeverBleedsOrGoesNegative() {
        MutableClock clock = new MutableClock(Instant.parse("2027-01-02T23:59:55Z"));
        AiWalletShield wallet = new AiWalletShield(
                1_000_000L,
                2_000_000L,
                10_000L,
                20_000L,
                512,
                clock
        );

        AiWalletShield.ReservationDecision day1Res = wallet.tryReserve("doctor-midnight", 1_000, 4_000);
        assertTrue(day1Res.allowed());
        assertEquals(9_000L, wallet.globalSpentTodayMicros());

        // Cross UTC midnight to 2027-01-03T00:00:05Z
        clock.setInstant(Instant.parse("2027-01-03T00:00:05Z"));
        assertEquals(0L, wallet.globalSpentTodayMicros());

        // Reserve on Day 2
        AiWalletShield.ReservationDecision day2Res = wallet.tryReserve("doctor-midnight", 1_000, 1_000);
        assertTrue(day2Res.allowed());
        assertEquals(3_000L, wallet.globalSpentTodayMicros());

        // Settle Day 1's reservation with a large refund AFTER midnight -> must NOT reduce Day 2's spend!
        assertTrue(wallet.settleReservation(day1Res.reservationId(), 100, 100));
        assertEquals(3_000L, wallet.globalSpentTodayMicros(),
                "Day 1 cross-midnight settlement must never alter Day 2 global spend");
    }

    @Test
    void t3AndT4_clientIpResolverFailsClosedOnNullOrInvalidPeerAndCanonicalizesIpv6() {
        ClientIpResolver resolver = new ClientIpResolver(ClientIpResolver.Strategy.RIGHTMOST_FORWARDED_FOR, null, 2);

        // Null, blank, or unparseable directPeerIp MUST fail closed to "unknown"
        assertEquals("unknown", resolver.resolve("203.0.113.10", "203.0.113.10", null));
        assertEquals("unknown", resolver.resolve("203.0.113.10", "203.0.113.10", "   "));
        assertEquals("unknown", resolver.resolve("203.0.113.10", "203.0.113.10", "evil-host.example"));
        assertEquals(3L, resolver.invalidPeerFallbacks());

        // Equivalent IPv6 addresses canonicalize identically in allowlists and quarantine tracking
        ShieldEngine engine = new ShieldEngine(ShieldConfig.defaults());
        engine.allowlistIp("2001:0db8:0000:0000:0000:0000:0000:0001");
        assertTrue(engine.isAllowlistedIp("2001:db8::1"));
        assertTrue(engine.isAllowlistedIp("[2001:DB8:0:0::1]:443"));
    }

    @Test
    void t7_controlPlaneResponseHmacAndTenantBindingAndHealthMetrics() {
        Instant now = Instant.parse("2027-01-02T12:00:00Z");
        String secret = "super-secret-hmac-key";
        String body = "{\"accepted\":true,\"projectId\":\"medflow-prod\",\"policyVersion\":5,"
                + "\"desiredPolicy\":{\"mode\":\"enforce\",\"allowlistedIps\":[\"2001:0db8:0000:0000::1\",\"not-an-ip\"]}}";

        ControlPlaneSyncClient compatClient = new ControlPlaneSyncClient(
                "https://openshield.cloud/api/v1/sync",
                "medflow-prod",
                "osk_live_key",
                secret,
                false,
                false
        );
        ControlPlaneSyncClient strictClient = new ControlPlaneSyncClient(
                "https://openshield.cloud/api/v1/sync",
                "medflow-prod",
                "osk_live_key",
                secret,
                false,
                true
        );

        String validSig = compatClient.computeResponseHmacSignature(now.getEpochSecond(), "medflow-prod", body);
        assertTrue(compatClient.verifyResponseSignature(Long.toString(now.getEpochSecond()), validSig, body, now));
        assertTrue(strictClient.verifyResponseSignature(Long.toString(now.getEpochSecond()), validSig, body, now));

        // Missing headers: allowed when requireSignedResponses=false, rejected when true
        assertTrue(compatClient.verifyResponseSignature(null, null, body, now));
        assertFalse(strictClient.verifyResponseSignature(null, null, body, now));

        // Tampered body or expired timestamp (> 300s) MUST always be rejected even when requireSignedResponses=false
        assertFalse(compatClient.verifyResponseSignature(
                Long.toString(now.getEpochSecond()), validSig, body + " ", now));
        assertFalse(compatClient.verifyResponseSignature(
                Long.toString(now.getEpochSecond() - 301L), validSig, body, now));

        // Policy parsing normalizes IPv6, drops invalid IPs, and rejects cross-tenant projectId
        ShieldEngine engine = new ShieldEngine(ShieldConfig.builder().mode(ShieldMode.OBSERVE).build());
        ControlPlaneManager manager = new ControlPlaneManager(engine, null, compatClient, true, Clock.fixed(now, ZoneOffset.UTC));
        RemoteFleetPolicy parsed = RemoteFleetPolicy.parseFromSyncResponse(body);
        assertNotNull(parsed);
        assertEquals("medflow-prod", parsed.projectId());
        assertEquals(List.of("2001:db8::1"), parsed.allowlistedIps());
        assertTrue(manager.applyRemotePolicy(parsed));
        assertTrue(engine.isAllowlistedIp("2001:db8::1"));

        String wrongTenantBody = "{\"accepted\":true,\"projectId\":\"other-tenant\",\"policyVersion\":99,"
                + "\"desiredPolicy\":{\"mode\":\"observe\"}}";
        RemoteFleetPolicy wrongTenant = RemoteFleetPolicy.parseFromSyncResponse(wrongTenantBody);
        assertNotNull(wrongTenant);
        assertFalse(manager.applyRemotePolicy(wrongTenant));
        assertEquals(ShieldMode.ENFORCE, engine.currentMode());

        EngineHealthMetrics health = manager.healthMetrics();
        assertTrue(health.invalidResponseSignatures() >= 3L);
    }

    @Test
    @SuppressWarnings("unchecked")
    void t8_matchesSharedCrossLanguageConformanceVectorsJson() throws Exception {
        Path specPath = Path.of("spec/conformance-vectors.json");
        if (!Files.exists(specPath)) {
            specPath = Path.of("../spec/conformance-vectors.json");
        }
        assertTrue(Files.exists(specPath), "Shared spec/conformance-vectors.json must exist");
        String json = Files.readString(specPath, StandardCharsets.UTF_8);

        // Reuse RemoteFleetPolicy's internal parser indirectly? Parse via tiny test helper over simple JSON structure:
        // Validate every vector using exact assertions parsed cleanly below.
        Map<String, Object> root = (Map<String, Object>) TestJson.parse(json);

        // 1. IP normalization vectors (RFC 5952 IPv6 + IPv4:port + ::ffff:v4)
        for (Map<String, Object> vec : (List<Map<String, Object>>) root.get("ipNormalization")) {
            String input = (String) vec.get("input");
            String expected = (String) vec.get("expected");
            assertEquals(expected, ClientIpResolver.normalizeIpLiteral(input), "IP normalization mismatch for: " + input);
        }

        // 2. Proxy resolution vectors
        for (Map<String, Object> vec : (List<Map<String, Object>>) root.get("proxyResolution")) {
            String strategyStr = (String) vec.get("strategy");
            ClientIpResolver.Strategy strategy = switch (strategyStr) {
                case "cloudflare" -> ClientIpResolver.Strategy.CLOUDFLARE;
                case "direct" -> ClientIpResolver.Strategy.DIRECT;
                default -> ClientIpResolver.Strategy.RIGHTMOST_FORWARDED_FOR;
            };
            int maxHops = ((Number) vec.get("maxHops")).intValue();
            ClientIpResolver resolver = new ClientIpResolver(strategy, null, maxHops);
            String actual = resolver.resolve(
                    (String) vec.get("xff"),
                    (String) vec.get("cfConnectingIp"),
                    (String) vec.get("directPeer")
            );
            assertEquals(vec.get("expected"), actual, "Proxy resolution mismatch for: " + vec.get("name"));
        }

        // 3. Hash-bounded key vectors
        for (Map<String, Object> vec : (List<Map<String, Object>>) root.get("boundKeys")) {
            String actual = PrivacyIpHasher.boundKey((String) vec.get("input"));
            assertEquals(vec.get("expected"), actual, "boundKey mismatch");
            assertTrue(actual.length() <= PrivacyIpHasher.MAX_STORE_KEY_LENGTH);
        }

        // 4. Session fingerprint vectors
        for (Map<String, Object> vec : (List<Map<String, Object>>) root.get("sessionFingerprints")) {
            assertEquals(vec.get("expected"), PrivacyIpHasher.fingerprintToken((String) vec.get("token")));
        }

        // 5. FormShield HMAC token vector
        Map<String, Object> formVec = (Map<String, Object>) root.get("formShieldToken");
        long issuedAt = ((Number) formVec.get("issuedAtMillis")).longValue();
        FormShield formShield = new FormShield(
                (String) formVec.get("secretSeed"),
                1_000L,
                60_000L,
                true,
                Clock.fixed(Instant.ofEpochMilli(issuedAt), ZoneOffset.UTC)
        );
        assertEquals(formVec.get("expectedToken"), formShield.issueTimestampToken());

        // 6. Control Plane response HMAC vector
        Map<String, Object> cpVec = (Map<String, Object>) root.get("controlPlaneResponseHmac");
        ControlPlaneSyncClient cpClient = new ControlPlaneSyncClient(
                "https://openshield.cloud/api/v1/sync",
                (String) cpVec.get("projectId"),
                "osk_test",
                (String) cpVec.get("secret")
        );
        assertEquals(
                cpVec.get("expectedSignature"),
                cpClient.computeResponseHmacSignature(
                        ((Number) cpVec.get("epochSeconds")).longValue(),
                        (String) cpVec.get("projectId"),
                        (String) cpVec.get("body")
                )
        );
    }

    /** Minimal zero-dep RFC 8259 parser for test fixture loading. */
    private static final class TestJson {
        private final String s;
        private int p = 0;

        private TestJson(String s) {
            this.s = s;
        }

        static Object parse(String s) {
            return new TestJson(s).val();
        }

        private Object val() {
            ws();
            char c = s.charAt(p);
            return switch (c) {
                case '{' -> obj();
                case '[' -> arr();
                case '"' -> str();
                case 't' -> { p += 4; yield Boolean.TRUE; }
                case 'f' -> { p += 5; yield Boolean.FALSE; }
                case 'n' -> { p += 4; yield null; }
                default -> num();
            };
        }

        private Map<String, Object> obj() {
            p++;
            Map<String, Object> m = new java.util.LinkedHashMap<>();
            ws();
            if (s.charAt(p) == '}') { p++; return m; }
            while (true) {
                ws();
                String k = str();
                ws(); p++;
                m.put(k, val());
                ws();
                if (s.charAt(p) == ',') { p++; } else { p++; return m; }
            }
        }

        private List<Object> arr() {
            p++;
            List<Object> l = new ArrayList<>();
            ws();
            if (s.charAt(p) == ']') { p++; return l; }
            while (true) {
                l.add(val());
                ws();
                if (s.charAt(p) == ',') { p++; } else { p++; return l; }
            }
        }

        private String str() {
            p++;
            StringBuilder sb = new StringBuilder();
            while (p < s.length()) {
                char c = s.charAt(p++);
                if (c == '"') return sb.toString();
                if (c == '\\') {
                    char e = s.charAt(p++);
                    switch (e) {
                        case '"', '\\', '/' -> sb.append(e);
                        case 'n' -> sb.append('\n');
                        case 'r' -> sb.append('\r');
                        case 't' -> sb.append('\t');
                        default -> sb.append(e);
                    }
                } else {
                    sb.append(c);
                }
            }
            throw new IllegalArgumentException("Unterminated string");
        }

        private Number num() {
            int start = p;
            if (s.charAt(p) == '-') p++;
            while (p < s.length() && Character.isDigit(s.charAt(p))) p++;
            return Long.parseLong(s.substring(start, p));
        }

        private void ws() {
            while (p < s.length() && Character.isWhitespace(s.charAt(p))) p++;
        }
    }
}
