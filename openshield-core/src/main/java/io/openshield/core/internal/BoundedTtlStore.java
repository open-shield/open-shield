package io.openshield.core.internal;

import io.openshield.core.privacy.PrivacyIpHasher;

import java.util.Iterator;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.LongAdder;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.BiFunction;

/**
 * Bounded, thread-safe in-memory key-value store with per-entry TTL expiration and strict
 * multi-threaded capacity enforcement ({@code map.size() <= maxEntries}).
 * <p>
 * Existing-key updates and below-capacity insertions run on a lock-free fast path; a dedicated
 * eviction lock is acquired only when inserting a new key at capacity and is never nested inside
 * {@link ConcurrentHashMap#compute} bin locks, eliminating deadlock risk.
 */
public final class BoundedTtlStore<V> {

    public record ExpiringValue<V>(V value, long expiresAtMillis) {
    }

    private static final int MAX_EXPIRED_SCAN_BUDGET = 512;

    private final ConcurrentHashMap<String, ExpiringValue<V>> map;
    private final int maxEntries;
    private final AtomicInteger reservedSlots = new AtomicInteger(0);
    private final ReentrantLock evictionLock = new ReentrantLock();
    private final LongAdder expiredEvictions = new LongAdder();
    private final LongAdder capacityShedEvictions = new LongAdder();

    public BoundedTtlStore(int maxEntries) {
        this.maxEntries = Math.max(128, maxEntries);
        this.map = new ConcurrentHashMap<>(Math.min(1024, this.maxEntries));
    }

    public V getIfPresent(String key, long nowMillis) {
        String safeKey = PrivacyIpHasher.boundKey(key);
        ExpiringValue<V> entry = map.get(safeKey);
        if (entry == null) {
            return null;
        }
        if (entry.expiresAtMillis() <= nowMillis) {
            if (map.remove(safeKey, entry)) {
                reservedSlots.decrementAndGet();
                expiredEvictions.increment();
            }
            return null;
        }
        return entry.value();
    }

    public V compute(String key, long nowMillis, BiFunction<String, V, ExpiringValue<V>> remappingFunction) {
        String safeKey = PrivacyIpHasher.boundKey(key);

        // 1. Lock-free fast path when key already occupies a slot in the map.
        if (map.get(safeKey) != null) {
            boolean[] invoked = {false};
            boolean[] removed = {false};
            ExpiringValue<V> updated = map.computeIfPresent(safeKey, (k, existing) -> {
                invoked[0] = true;
                V activeValue = (existing.expiresAtMillis() > nowMillis) ? existing.value() : null;
                ExpiringValue<V> next = remappingFunction.apply(k, activeValue);
                if (next == null) {
                    removed[0] = true;
                }
                return next;
            });
            if (invoked[0]) {
                if (removed[0]) {
                    reservedSlots.decrementAndGet();
                }
                return (updated == null) ? null : updated.value();
            }
            // Key vanished concurrently before computeIfPresent locked its bin; fall through to insert path.
        }

        // 2. Insert path: atomically reserve 1 slot <= maxEntries before inserting into ConcurrentHashMap.
        acquireSlotForInsert(nowMillis);

        int[] slotDelta = {0};
        ExpiringValue<V> updated;
        try {
            updated = map.compute(safeKey, (k, existing) -> {
                V activeValue = (existing != null && existing.expiresAtMillis() > nowMillis)
                        ? existing.value()
                        : null;
                ExpiringValue<V> next = remappingFunction.apply(k, activeValue);
                if (existing == null && next != null) {
                    slotDelta[0] = 0; // Consumed the 1 slot reserved above.
                } else if (existing != null && next != null) {
                    slotDelta[0] = -1; // Key was inserted concurrently; release our spare reserved slot.
                } else if (existing == null) {
                    slotDelta[0] = -1; // Remapping returned null without inserting; release reserved slot.
                } else {
                    slotDelta[0] = -2; // Existing key was deleted AND our spare reserved slot is unused.
                }
                return next;
            });
        } catch (RuntimeException | Error ex) {
            reservedSlots.decrementAndGet();
            throw ex;
        }

        if (slotDelta[0] != 0) {
            reservedSlots.addAndGet(slotDelta[0]);
        }
        return (updated == null) ? null : updated.value();
    }

    public void remove(String key) {
        if (map.remove(PrivacyIpHasher.boundKey(key)) != null) {
            reservedSlots.decrementAndGet();
        }
    }

    public int estimatedSize() {
        return Math.max(0, reservedSlots.get());
    }

    /**
     * Returns the backing {@link ConcurrentHashMap#size()} (exact when quiescent;
     * may transiently over/under-estimate during concurrent updates due to striped counters).
     */
    public int backingMapSize() {
        return map.size();
    }

    public int maxEntries() {
        return maxEntries;
    }

    public long expiredEvictions() {
        return expiredEvictions.sum();
    }

    public long capacityShedEvictions() {
        return capacityShedEvictions.sum();
    }

    public long totalEvictions() {
        return expiredEvictions.sum() + capacityShedEvictions.sum();
    }

    public void evictExpired(long nowMillis) {
        for (Map.Entry<String, ExpiringValue<V>> entry : map.entrySet()) {
            if (entry.getValue().expiresAtMillis() <= nowMillis) {
                if (map.remove(entry.getKey(), entry.getValue())) {
                    reservedSlots.decrementAndGet();
                    expiredEvictions.increment();
                }
            }
        }
    }

    private void acquireSlotForInsert(long nowMillis) {
        while (true) {
            int current = reservedSlots.get();
            if (current < maxEntries) {
                if (reservedSlots.compareAndSet(current, current + 1)) {
                    return;
                }
                continue;
            }
            int freed = evictBatchUnderLock(nowMillis);
            if (freed == 0) {
                // All slots are transiently in-flight in other threads' map.compute(); yield briefly.
                Thread.onSpinWait();
                Thread.yield();
            }
        }
    }

    private int evictBatchUnderLock(long nowMillis) {
        evictionLock.lock();
        try {
            if (reservedSlots.get() < maxEntries) {
                return 1;
            }
            int freed = 0;
            int scanned = 0;
            for (Map.Entry<String, ExpiringValue<V>> entry : map.entrySet()) {
                if (entry.getValue().expiresAtMillis() <= nowMillis) {
                    if (map.remove(entry.getKey(), entry.getValue())) {
                        reservedSlots.decrementAndGet();
                        expiredEvictions.increment();
                        freed++;
                    }
                }
                if (++scanned >= MAX_EXPIRED_SCAN_BUDGET && reservedSlots.get() < maxEntries) {
                    return freed;
                }
                if (scanned >= MAX_EXPIRED_SCAN_BUDGET * 2) {
                    break;
                }
            }
            if (reservedSlots.get() < maxEntries) {
                return freed;
            }

            // Still at capacity under active multi-key flood: shed a bounded batch (10%, capped at 256).
            int toRemove = Math.min(256, Math.max(1, maxEntries / 10));
            int shed = 0;
            Iterator<Map.Entry<String, ExpiringValue<V>>> it = map.entrySet().iterator();
            while (it.hasNext() && shed < toRemove) {
                Map.Entry<String, ExpiringValue<V>> entry = it.next();
                if (map.remove(entry.getKey(), entry.getValue())) {
                    reservedSlots.decrementAndGet();
                    capacityShedEvictions.increment();
                    shed++;
                    freed++;
                }
            }
            return freed;
        } finally {
            evictionLock.unlock();
        }
    }
}
