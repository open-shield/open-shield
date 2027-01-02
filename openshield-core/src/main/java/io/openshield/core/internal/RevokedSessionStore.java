package io.openshield.core.internal;

import io.openshield.core.BlockReason;

/**
 * Sub-millisecond in-memory fence for compromised stateless JWT / session tokens.
 * <p>
 * Stores only the SHA-256 fingerprint of revoked tokens (never raw credentials) until
 * natural token expiration (default 24 hours). When the legitimate user re-authenticates,
 * their newly issued token has a new fingerprint and works immediately with zero lockout!
 */
public final class RevokedSessionStore {

    public record RevokedSession(BlockReason triggerReason, long revokedUntilMillis, String matchedRule) {
        public long remainingSeconds(long nowMillis) {
            return Math.max(1L, (revokedUntilMillis - nowMillis + 999L) / 1000L);
        }
    }

    private final BoundedTtlStore<RevokedSession> store;
    private final long retentionMillis;

    public RevokedSessionStore(int maxTrackedSessions, long retentionSeconds) {
        this.store = new BoundedTtlStore<>(maxTrackedSessions);
        this.retentionMillis = Math.max(300L, retentionSeconds) * 1000L;
    }

    public RevokedSession findIfRevoked(String sessionFingerprint, long nowMillis) {
        if (sessionFingerprint == null || sessionFingerprint.isBlank()) {
            return null;
        }
        return store.getIfPresent(sessionFingerprint, nowMillis);
    }

    /**
     * Marks a session fingerprint as revoked. Returns {@code true} if this call newly revoked
     * the session (so notifications fire exactly once per stolen token, not on every retry!).
     */
    public boolean revokeOnce(
            String sessionFingerprint,
            BlockReason triggerReason,
            String matchedRule,
            long nowMillis
    ) {
        if (sessionFingerprint == null || sessionFingerprint.isBlank()) {
            return false;
        }
        boolean[] newlyRevoked = {false};
        long until = nowMillis + retentionMillis;
        store.compute(sessionFingerprint, nowMillis, (k, existing) -> {
            if (existing != null && existing.revokedUntilMillis() > nowMillis) {
                return new BoundedTtlStore.ExpiringValue<>(existing, existing.revokedUntilMillis());
            }
            newlyRevoked[0] = true;
            return new BoundedTtlStore.ExpiringValue<>(
                    new RevokedSession(triggerReason, until, matchedRule),
                    until
            );
        });
        return newlyRevoked[0];
    }

    public long expiredEvictions() {
        return store.expiredEvictions();
    }

    public long capacityShedEvictions() {
        return store.capacityShedEvictions();
    }
}
