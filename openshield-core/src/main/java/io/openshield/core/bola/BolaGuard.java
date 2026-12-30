package io.openshield.core.bola;

import io.openshield.core.ActorTier;
import io.openshield.core.BlockReason;
import io.openshield.core.ShieldDecision;
import io.openshield.core.ShieldEngine;
import io.openshield.core.ShieldRequestContext;
import io.openshield.core.internal.DistinctResourceTracker;
import io.openshield.core.telemetry.SecurityEventType;

import java.time.Clock;

/**
 * Ring 2B — Runtime BOLA / IDOR (OWASP API1:2023) Guard:
 * <ul>
 *   <li><b>Declarative Ownership Verification</b>: fail-closed check via {@link ResourceOwnershipResolver}
 *       with optional stealth 404 mode and automatic session revocation on repeated cross-owner probes.</li>
 *   <li><b>Zero-Code Behavioral BOLA Probing Detector</b>: tracks distinct denied ({@code 403}/{@code 404})
 *       protected resources per authenticated session and revokes hostile sessions automatically.</li>
 * </ul>
 */
public final class BolaGuard {

    private final ShieldEngine engine;
    private final ResourceOwnershipResolver ownershipResolver;
    private final DistinctResourceTracker unauthorizedOwnershipTracker;
    private final DistinctResourceTracker deniedResponseTracker;
    private final int maxUnauthorizedOwnershipProbes;
    private final int maxDeniedResponseProbes;
    private final Clock clock;

    public BolaGuard(
            ShieldEngine engine,
            ResourceOwnershipResolver ownershipResolver,
            int windowSeconds,
            int maxUnauthorizedOwnershipProbes,
            int maxDeniedResponseProbes,
            int maxTrackedActors,
            Clock clock
    ) {
        this.engine = engine;
        this.ownershipResolver = ownershipResolver;
        int safeWindow = Math.max(10, windowSeconds);
        int safeActors = Math.max(256, maxTrackedActors);
        this.maxUnauthorizedOwnershipProbes = Math.max(1, maxUnauthorizedOwnershipProbes);
        this.maxDeniedResponseProbes = Math.max(2, maxDeniedResponseProbes);
        this.unauthorizedOwnershipTracker = new DistinctResourceTracker(safeWindow, this.maxUnauthorizedOwnershipProbes, safeActors);
        this.deniedResponseTracker = new DistinctResourceTracker(safeWindow, this.maxDeniedResponseProbes, safeActors);
        this.clock = (clock != null) ? clock : Clock.systemUTC();
    }

    /**
     * Verifies object ownership before a protected controller handler executes.
     * Fails closed whenever {@code actorId} is missing, {@code ownershipResolver} is absent,
     * or {@code ownershipResolver.isOwner(...)} returns {@code false} / throws.
     */
    public ShieldDecision verifyOwnership(
            ShieldRequestContext context,
            String resourceType,
            String resourceId,
            boolean allowTrustedBypass,
            boolean stealthNotFound
    ) {
        if (context == null) {
            return ShieldDecision.violation(engine.currentMode(), BlockReason.BOLA_IDOR_ATTEMPT, stealthNotFound ? 404 : 403, 1L, 1, "bola:missing-context");
        }
        if (allowTrustedBypass && context.actorTier() == ActorTier.TRUSTED) {
            return ShieldDecision.allow();
        }
        String actorId = context.authenticatedActorId();
        boolean isOwner = false;
        if (actorId != null && !actorId.isBlank() && resourceId != null && !resourceId.isBlank() && ownershipResolver != null) {
            try {
                isOwner = ownershipResolver.isOwner(actorId, resourceType, resourceId);
            } catch (RuntimeException ignored) {
                isOwner = false; // Fail-closed on resolver errors
            }
        }
        if (isOwner) {
            return ShieldDecision.allow();
        }

        String trackerKey = buildActorSessionKey(context);
        String resourceKey = ((resourceType == null || resourceType.isBlank()) ? "resource" : resourceType.trim())
                + ":" + ((resourceId == null || resourceId.isBlank()) ? "missing" : resourceId.trim());
        int distinctCount =
                unauthorizedOwnershipTracker.recordAccessAndCountDistinct(trackerKey, resourceKey, clock.millis());

        String rule = "bola-ownership:" + resourceType;
        if (distinctCount >= maxUnauthorizedOwnershipProbes
                && context.sessionFingerprint() != null
                && !context.sessionFingerprint().isBlank()) {
            return engine.revokeSessionOnViolation(
                    context,
                    BlockReason.BOLA_IDOR_ATTEMPT,
                    distinctCount,
                    rule + ":session-revoked"
            );
        }

        return engine.reportModuleViolation(
                context,
                SecurityEventType.BOLA_IDOR_BLOCKED,
                BlockReason.BOLA_IDOR_ATTEMPT,
                stealthNotFound ? 404 : 403,
                0L,
                false,
                rule
        );
    }

    /**
     * Zero-code post-response BOLA detector: call when an authenticated actor receives HTTP 403 or 404
     * on a protected resource path (e.g. blocked by RLS or service-layer ownership checks).
     */
    public ShieldDecision recordDeniedResourceProbe(
            ShieldRequestContext context,
            String resourceKey,
            int httpStatus
    ) {
        if (context == null
                || context.authenticatedActorId() == null
                || context.authenticatedActorId().isBlank()
                || resourceKey == null
                || resourceKey.isBlank()
                || (httpStatus != 403 && httpStatus != 404)) {
            return ShieldDecision.allow();
        }

        String trackerKey = buildActorSessionKey(context);
        int distinctCount =
                deniedResponseTracker.recordAccessAndCountDistinct(trackerKey, resourceKey, clock.millis());

        if (distinctCount < maxDeniedResponseProbes) {
            return ShieldDecision.allow();
        }

        String rule = "bola-denied-probe:" + httpStatus + ":distinct=" + distinctCount;
        if (context.sessionFingerprint() != null && !context.sessionFingerprint().isBlank()) {
            return engine.revokeSessionOnViolation(
                    context,
                    BlockReason.BOLA_IDOR_ATTEMPT,
                    distinctCount,
                    rule
            );
        }
        return engine.reportModuleViolation(
                context,
                SecurityEventType.BOLA_IDOR_BLOCKED,
                BlockReason.BOLA_IDOR_ATTEMPT,
                403,
                0L,
                false,
                rule
        );
    }

    private static String buildActorSessionKey(ShieldRequestContext context) {
        String actor = (context.authenticatedActorId() != null && !context.authenticatedActorId().isBlank())
                ? context.authenticatedActorId()
                : context.clientIp();
        String fp = (context.sessionFingerprint() != null && !context.sessionFingerprint().isBlank())
                ? context.sessionFingerprint()
                : "nosession";
        return "bola:" + actor + ":" + fp;
    }
}
