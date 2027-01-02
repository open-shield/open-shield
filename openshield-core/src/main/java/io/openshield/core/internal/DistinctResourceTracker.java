package io.openshield.core.internal;

import io.openshield.core.privacy.PrivacyIpHasher;

import java.util.HashSet;
import java.util.Set;

/**
 * Tracks how many <em>distinct</em> protected records (e.g. distinct patient charts or customer files)
 * an authenticated session or actor accesses within a rolling time window.
 * <p>
 * Distinguishes normal heavy UI workflows (100 API calls across 3 open patient tabs = 3 distinct records)
 * from automated malware data exfiltration (40 distinct patient charts scraped in 60 seconds = 40 records).
 */
public final class DistinctResourceTracker {

    record WindowSet(long windowId, Set<String> previousIds, Set<String> currentIds) {
    }

    private final BoundedTtlStore<WindowSet> store;
    private final long windowMillis;
    private final int hardCapPerWindow;

    public DistinctResourceTracker(int windowSeconds, int maxDistinctThreshold, int maxTrackedActors) {
        this.windowMillis = Math.max(5, windowSeconds) * 1000L;
        this.hardCapPerWindow = Math.max(10, maxDistinctThreshold * 2);
        this.store = new BoundedTtlStore<>(maxTrackedActors);
    }

    /**
     * Records access to {@code resourceKey} and returns the estimated distinct resources accessed
     * across the sliding window.
     */
    public int recordAccessAndCountDistinct(String actorKey, String resourceKey, long nowMillis) {
        long currentWindowId = nowMillis / windowMillis;
        String safeResourceKey = PrivacyIpHasher.boundKey(resourceKey);
        int[] distinctCount = new int[1];

        store.compute(actorKey, nowMillis, (k, existing) -> {
            Set<String> prev;
            Set<String> curr;
            if (existing == null || existing.windowId() < currentWindowId - 1) {
                prev = Set.of();
                curr = new HashSet<>();
            } else if (existing.windowId() == currentWindowId - 1) {
                prev = existing.currentIds();
                curr = new HashSet<>();
            } else {
                prev = existing.previousIds();
                curr = new HashSet<>(existing.currentIds());
            }

            if (curr.size() < hardCapPerWindow) {
                curr.add(safeResourceKey);
            }

            int unionSize = curr.size();
            for (String prevItem : prev) {
                if (!curr.contains(prevItem)) {
                    unionSize++;
                }
            }
            distinctCount[0] = unionSize;

            return new BoundedTtlStore.ExpiringValue<>(
                    new WindowSet(currentWindowId, Set.copyOf(prev), Set.copyOf(curr)),
                    nowMillis + (2 * windowMillis)
            );
        });

        return distinctCount[0];
    }

    public void reset(String actorKey) {
        store.remove(actorKey);
    }

    public long expiredEvictions() {
        return store.expiredEvictions();
    }

    public long capacityShedEvictions() {
        return store.capacityShedEvictions();
    }
}
