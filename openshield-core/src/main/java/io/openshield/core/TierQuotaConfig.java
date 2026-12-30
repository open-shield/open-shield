package io.openshield.core;

/**
 * Token-Bucket capacity and continuous refill rate for an {@link ActorTier}.
 *
 * @param capacity        Maximum tokens held in the bucket (absorbs legitimate UI page-load micro-bursts)
 * @param refillPerSecond Tokens continuously added per second
 */
public record TierQuotaConfig(int capacity, double refillPerSecond) {
    public TierQuotaConfig {
        capacity = Math.max(1, capacity);
        refillPerSecond = Math.max(0.001, refillPerSecond);
    }
}
