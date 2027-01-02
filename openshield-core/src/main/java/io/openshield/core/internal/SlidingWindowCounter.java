package io.openshield.core.internal;

import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Lock-free O(1) Sliding-Window Counter rate limiter.
 * <p>
 * Eliminates the classic 2x boundary-burst vulnerability of fixed-window counters
 * by interpolating the previous window's count with the current window's elapsed fraction:
 * <pre>
 *   estimatedCount = previousCount * (1 - elapsedFraction) + currentCount
 * </pre>
 */
public final class SlidingWindowCounter {

    public record AcquireResult(boolean allowed, double estimatedCount, long retryAfterSeconds) {
    }

    record WindowState(long windowId, int previousCount, int currentCount) {
    }

    private final BoundedTtlStore<WindowState> store;
    private final long windowMillis;

    public SlidingWindowCounter(int windowSeconds, int maxTrackedActors) {
        this.windowMillis = Math.max(1, windowSeconds) * 1000L;
        this.store = new BoundedTtlStore<>(maxTrackedActors);
    }

    public AcquireResult tryAcquire(String key, int limit, int cost, long nowMillis) {
        int effectiveCost = Math.max(1, cost);
        long currentWindowId = nowMillis / windowMillis;
        double elapsedFraction = (double) (nowMillis % windowMillis) / (double) windowMillis;
        double previousWeight = 1.0 - elapsedFraction;

        AtomicBoolean accepted = new AtomicBoolean(false);
        AtomicLong retryAfterHolder = new AtomicLong(0L);
        double[] estimatedHolder = new double[1];

        store.compute(key, nowMillis, (k, existing) -> {
            int prev = 0;
            int curr = 0;
            if (existing != null) {
                if (existing.windowId() == currentWindowId) {
                    prev = existing.previousCount();
                    curr = existing.currentCount();
                } else if (existing.windowId() == currentWindowId - 1) {
                    prev = existing.currentCount();
                    curr = 0;
                }
            }

            double estimatedAfter = (prev * previousWeight) + curr + effectiveCost;
            estimatedHolder[0] = estimatedAfter;

            if (estimatedAfter > limit) {
                accepted.set(false);
                long remainingWindowMs = windowMillis - (nowMillis % windowMillis);
                long retrySec = Math.max(1L, (remainingWindowMs + 999L) / 1000L);
                retryAfterHolder.set(retrySec);
                if (prev == 0 && curr == 0) {
                    return null;
                }
                return new BoundedTtlStore.ExpiringValue<>(
                        new WindowState(currentWindowId, prev, curr),
                        nowMillis + (2 * windowMillis)
                );
            }

            accepted.set(true);
            return new BoundedTtlStore.ExpiringValue<>(
                    new WindowState(currentWindowId, prev, curr + effectiveCost),
                    nowMillis + (2 * windowMillis)
            );
        });

        return new AcquireResult(accepted.get(), estimatedHolder[0], retryAfterHolder.get());
    }

    public int recordAndEstimate(String key, long nowMillis) {
        long currentWindowId = nowMillis / windowMillis;
        double elapsedFraction = (double) (nowMillis % windowMillis) / (double) windowMillis;
        double previousWeight = 1.0 - elapsedFraction;
        int[] estimated = new int[1];

        store.compute(key, nowMillis, (k, existing) -> {
            int prev = 0;
            int curr = 0;
            if (existing != null) {
                if (existing.windowId() == currentWindowId) {
                    prev = existing.previousCount();
                    curr = existing.currentCount();
                } else if (existing.windowId() == currentWindowId - 1) {
                    prev = existing.currentCount();
                    curr = 0;
                }
            }
            int nextCurr = curr + 1;
            estimated[0] = (int) Math.ceil((prev * previousWeight) + nextCurr);
            return new BoundedTtlStore.ExpiringValue<>(
                    new WindowState(currentWindowId, prev, nextCurr),
                    nowMillis + (2 * windowMillis)
            );
        });

        return estimated[0];
    }

    public void reset(String key) {
        store.remove(key);
    }

    public long expiredEvictions() {
        return store.expiredEvictions();
    }

    public long capacityShedEvictions() {
        return store.capacityShedEvictions();
    }
}
