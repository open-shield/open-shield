package io.openshield.core;

import io.openshield.core.bola.BolaGuard;
import io.openshield.core.bola.OpaqueIdSigner;
import io.openshield.core.bola.ResourceOwnershipResolver;
import io.openshield.core.telemetry.CompromisedSessionEvent;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.*;

class BolaIdorTest {

    @Test
    void opaqueIdSignerBindsResourceHandlesCryptographicallyToActorAndType() {
        OpaqueIdSigner signer = new OpaqueIdSigner("bola-opaque-secret-2026");

        String handleForAlice = signer.sign("user-alice", "invoice", "inv-1042");
        assertTrue(handleForAlice.startsWith("oid1."));

        // Alice can decode her own invoice handle in O(1)
        assertEquals(Optional.of("inv-1042"), signer.verifyAndDecode("user-alice", "invoice", handleForAlice));

        // Bob tries to replay Alice's exact handle -> mathematically rejected!
        assertEquals(Optional.empty(), signer.verifyAndDecode("user-bob", "invoice", handleForAlice));

        // Alice tries to use an invoice handle on an "order" endpoint -> type confusion rejected!
        assertEquals(Optional.empty(), signer.verifyAndDecode("user-alice", "order", handleForAlice));

        // Tampered handle -> rejected!
        assertEquals(Optional.empty(), signer.verifyAndDecode("user-alice", "invoice", handleForAlice + "0"));
    }

    @Test
    void bolaGuardBlocksCrossOwnerAccessSupportsStealth404AndRevokesSessionOnRepeatedProbes() {
        List<CompromisedSessionEvent> alerts = new ArrayList<>();
        ShieldEngine engine = new ShieldEngine(
                ShieldConfig.builder().mode(ShieldMode.ENFORCE).build(),
                ev -> {},
                alerts::add,
                Clock.systemUTC()
        );

        Map<String, String> invoiceOwners = Map.of(
                "inv-1", "user-alice",
                "inv-2", "user-bob",
                "inv-3", "user-carol",
                "inv-4", "user-dave"
        );
        ResourceOwnershipResolver resolver = (actorId, type, resourceId) ->
                actorId.equals(invoiceOwners.get(resourceId));

        BolaGuard guard = new BolaGuard(engine, resolver, 60, 3, 5, 1000, Clock.systemUTC());

        // 1. Alice accesses her own invoice -> allowed!
        ShieldRequestContext aliceCtx = new ShieldRequestContext(
                "GET", "/api/v1/invoices/inv-1", "198.51.100.10", "user-alice", ActorTier.STANDARD, "sfp_alice_1"
        );
        assertTrue(guard.verifyOwnership(aliceCtx, "invoice", "inv-1", false, false).allowed());

        // 2. Alice probes Bob's invoice (stealthNotFound=true -> HTTP 404 BOLA_IDOR_ATTEMPT)
        ShieldDecision probe1 = guard.verifyOwnership(aliceCtx, "invoice", "inv-2", false, true);
        assertFalse(probe1.allowed());
        assertEquals(404, probe1.httpStatus());
        assertEquals(BlockReason.BOLA_IDOR_ATTEMPT, probe1.reason());

        // 3. Alice probes Carol's invoice (stealthNotFound=false -> HTTP 403 BOLA_IDOR_ATTEMPT)
        ShieldDecision probe2 = guard.verifyOwnership(aliceCtx, "invoice", "inv-3", false, false);
        assertFalse(probe2.allowed());
        assertEquals(403, probe2.httpStatus());

        // 4. Alice probes Dave's invoice (3rd distinct unauthorized ID -> automatic 401 SESSION_REVOKED!)
        ShieldDecision probe3 = guard.verifyOwnership(aliceCtx, "invoice", "inv-4", false, false);
        assertFalse(probe3.allowed());
        assertEquals(401, probe3.httpStatus());
        assertEquals(BlockReason.SESSION_REVOKED, probe3.reason());
        assertEquals(1, alerts.size());
        assertEquals(BlockReason.BOLA_IDOR_ATTEMPT, alerts.getFirst().triggerReason());

        // 5. Alice's revoked session is now blocked even on her own invoice!
        assertFalse(engine.evaluatePostAuthQuota(aliceCtx).decision().allowed());
    }

    @Test
    void zeroCodeBehavioralDetectorRevokesSessionAfterRepeatedDeniedResourceProbes() {
        List<CompromisedSessionEvent> alerts = new ArrayList<>();
        ShieldEngine engine = new ShieldEngine(
                ShieldConfig.builder().mode(ShieldMode.ENFORCE).build(),
                ev -> {},
                alerts::add,
                Clock.systemUTC()
        );
        BolaGuard guard = new BolaGuard(engine, null, 60, 3, 4, 1000, Clock.systemUTC());
        ShieldRequestContext attackerCtx = new ShieldRequestContext(
                "GET", "/api/v1/patients/p-1", "198.51.100.77", "user-eve", ActorTier.STANDARD, "sfp_eve_1"
        );

        assertTrue(guard.recordDeniedResourceProbe(attackerCtx, "patient:p-1", 403).allowed());
        assertTrue(guard.recordDeniedResourceProbe(attackerCtx, "patient:p-2", 404).allowed());
        assertTrue(guard.recordDeniedResourceProbe(attackerCtx, "patient:p-3", 403).allowed());

        // 4th distinct denied resource ID -> session revoked!
        ShieldDecision revoked = guard.recordDeniedResourceProbe(attackerCtx, "patient:p-4", 403);
        assertFalse(revoked.allowed());
        assertEquals(401, revoked.httpStatus());
        assertEquals(BlockReason.SESSION_REVOKED, revoked.reason());
        assertEquals(1, alerts.size());
    }
}
