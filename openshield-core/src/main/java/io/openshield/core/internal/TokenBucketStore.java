package io.openshield.core.internal;

import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Lock-free continuous-refill Token Bucket store backed by {@link BoundedTtlStore}.
 * <p>
 * Supports variable request {@code cost} weights without background refill threads:
 * tokens are lazily replenished on each access based on exact elapsed milliseconds.
 */
public final class TokenBucketStore {

    public record ConsumeResult(
            boolean allowed,
            int remainingTokens,
            int limitCapacity,
            long retryAfterSeconds
    ) {
    }

    record BucketState(double tokens, long lastRefillMillis) {
    }

    private final BoundedTtlStore<BucketState> store;

    public TokenBucketStore(int maxTrackedBuckets) {
        this.store = new BoundedTtlStore<>(maxTrackedBuckets);
    }

    public ConsumeResult tryConsume(
            String bucketKey,
            int capacity,
            double refillPerSecond,
            int cost,
            long nowMillis
    ) {
        int effectiveCapacity = Math.max(1, capacity);
        double effectiveRefill = Math.max(0.001, refillPerSecond);
        int effectiveCost = Math.max(1, Math.min(cost, effectiveCapacity));

        // Bucket returns to full capacity after idleSeconds = capacity / refillPerSecond; expire slightly after.
        long fullRecoveryMillis = Math.max(60_000L, (long) Math.ceil((effectiveCapacity / effectiveRefill) * 1500.0));

        AtomicBoolean accepted = new AtomicBoolean(false);
        AtomicLong retryHolder = new AtomicLong(0L);
        int[] remainingHolder = new int[1];

        store.compute(bucketKey, nowMillis, (k, existing) -> {
            double available;
            if (existing == null) {
                available = effectiveCapacity;
            } else {
                double elapsedSeconds = Math.max(0.0, (nowMillis - existing.lastRefillMillis()) / 1000.0);
                available = Math.min(effectiveCapacity, existing.tokens() + (elapsedSeconds * effectiveRefill));
            }

            if (available < effectiveCost) {
                accepted.set(false);
                remainingHolder[0] = (int) Math.floor(Math.max(0.0, available));
                double deficit = effectiveCost - available;
                long retrySec = Math.max(1L, (long) Math.ceil(deficit / effectiveRefill));
                retryHolder.set(retrySec);
                return new BoundedTtlStore.ExpiringValue<>(
                        new BucketState(available, nowMillis),
                        nowMillis + fullRecoveryMillis
                );
            }

            double nextTokens = available - effectiveCost;
            accepted.set(true);
            remainingHolder[0] = (int) Math.floor(nextTokens);
            return new BoundedTtlStore.ExpiringValue<>(
                    new BucketState(nextTokens, nowMillis),
                    nowMillis + fullRecoveryMillis
            );
        });

        return new ConsumeResult(
                accepted.get(),
                remainingHolder[0],
                effectiveCapacity,
                retryHolder.get()
        );
    }

    public void reset(String bucketKey) {
        store.remove(bucketKey);
    }

    public long expiredEvictions() {
        return store.expiredEvictions();
    }

    public long capacityShedEvictions() {
        return store.capacityShedEvictions();
    }
}
