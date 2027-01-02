package io.openshield.core.internal;

import io.openshield.core.BlockReason;

/**
 * Tracks quarantined actors and implements progressive ban escalation (exponential backoff).
 * <p>
 * Repeat offenders who resume attacking within 24 hours of a previous quarantine receive
 * progressively longer bans: {@code baseBan * 4^(strike - 1)}, capped at {@code maxBanSeconds}.
 */
public final class QuarantineRegistry {

    public record QuarantineEntry(
            BlockReason reason,
            long quarantinedUntilMillis,
            int strikeCount,
            long lastBanDurationSeconds,
            String matchedRule
    ) {
        public boolean isActive(long nowMillis) {
            return quarantinedUntilMillis > nowMillis;
        }

        public long remainingSeconds(long nowMillis) {
            long remainingMs = quarantinedUntilMillis - nowMillis;
            return Math.max(1L, (remainingMs + 999L) / 1000L);
        }
    }

    private static final long STRIKE_MEMORY_RETENTION_MILLIS = 24L * 3600L * 1000L;

    private final BoundedTtlStore<QuarantineEntry> store;

    public QuarantineRegistry(int maxTrackedActors) {
        this.store = new BoundedTtlStore<>(maxTrackedActors);
    }

    public QuarantineEntry findActive(String actorKey, long nowMillis) {
        QuarantineEntry entry = store.getIfPresent(actorKey, nowMillis);
        if (entry != null && entry.isActive(nowMillis)) {
            return entry;
        }
        return null;
    }

    public QuarantineEntry quarantine(
            String actorKey,
            BlockReason reason,
            long baseBanSeconds,
            long maxBanSeconds,
            String matchedRule,
            long nowMillis
    ) {
        return store.compute(actorKey, nowMillis, (key, existing) -> {
            int nextStrike = (existing == null) ? 1 : existing.strikeCount() + 1;
            long escalatedSeconds = computeEscalatedBanSeconds(baseBanSeconds, maxBanSeconds, nextStrike);
            long untilMillis = nowMillis + (escalatedSeconds * 1000L);
            long recordExpiryMillis = Math.max(untilMillis, nowMillis + STRIKE_MEMORY_RETENTION_MILLIS);

            QuarantineEntry updated = new QuarantineEntry(
                    reason,
                    untilMillis,
                    nextStrike,
                    escalatedSeconds,
                    matchedRule
            );
            return new BoundedTtlStore.ExpiringValue<>(updated, recordExpiryMillis);
        });
    }

    public void pardon(String actorKey) {
        store.remove(actorKey);
    }

    public long expiredEvictions() {
        return store.expiredEvictions();
    }

    public long capacityShedEvictions() {
        return store.capacityShedEvictions();
    }

    static long computeEscalatedBanSeconds(long baseSeconds, long maxSeconds, int strike) {
        if (strike <= 1 || baseSeconds >= maxSeconds) {
            return Math.min(baseSeconds, maxSeconds);
        }
        long current = baseSeconds;
        for (int i = 1; i < strike; i++) {
            if (current >= maxSeconds / 4) {
                return maxSeconds;
            }
            current *= 4L;
        }
        return Math.min(current, maxSeconds);
    }
}
