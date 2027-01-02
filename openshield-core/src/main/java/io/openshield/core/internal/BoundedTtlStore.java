package io.openshield.core.internal;

import io.openshield.core.privacy.PrivacyIpHasher;

import java.util.Iterator;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.BiFunction;

/**
 * Bounded, thread-safe in-memory key-value store with per-entry TTL expiration.
 * <p>
 * Protects the host JVM from memory-exhaustion DDoS attacks where an attacker
 * floods the server from millions of spoofed or rotated IP addresses.
 */
public final class BoundedTtlStore<V> {

    public record ExpiringValue<V>(V value, long expiresAtMillis) {
    }

    private static final int MAX_EXPIRED_SCAN_BUDGET = 2_048;

    private final ConcurrentHashMap<String, ExpiringValue<V>> map;
    private final int maxEntries;
    private final AtomicBoolean evictionInProgress = new AtomicBoolean(false);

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
            map.remove(safeKey, entry);
            return null;
        }
        return entry.value();
    }

    public V compute(String key, long nowMillis, BiFunction<String, V, ExpiringValue<V>> remappingFunction) {
        String safeKey = PrivacyIpHasher.boundKey(key);
        if (!map.containsKey(safeKey) && map.size() >= maxEntries) {
            evictToCapacity(nowMillis);
        }
        ExpiringValue<V> updated = map.compute(safeKey, (k, existing) -> {
            V activeValue = (existing != null && existing.expiresAtMillis() > nowMillis)
                    ? existing.value()
                    : null;
            return remappingFunction.apply(k, activeValue);
        });
        return (updated == null) ? null : updated.value();
    }

    public void remove(String key) {
        map.remove(PrivacyIpHasher.boundKey(key));
    }

    public int estimatedSize() {
        return map.size();
    }

    public void evictExpired(long nowMillis) {
        for (Map.Entry<String, ExpiringValue<V>> entry : map.entrySet()) {
            if (entry.getValue().expiresAtMillis() <= nowMillis) {
                map.remove(entry.getKey(), entry.getValue());
            }
        }
    }

    private void evictToCapacity(long nowMillis) {
        if (!evictionInProgress.compareAndSet(false, true)) {
            return;
        }
        try {
            int scanned = 0;
            for (Map.Entry<String, ExpiringValue<V>> entry : map.entrySet()) {
                if (entry.getValue().expiresAtMillis() <= nowMillis) {
                    map.remove(entry.getKey(), entry.getValue());
                }
                if (++scanned >= MAX_EXPIRED_SCAN_BUDGET && map.size() < maxEntries) {
                    return;
                }
                if (scanned >= MAX_EXPIRED_SCAN_BUDGET * 2) {
                    break;
                }
            }
            if (map.size() < maxEntries) {
                return;
            }
            // Still full under active multi-IP flood: shed ~10% (capped at 1024 per batch) in bounded time.
            int toRemove = Math.min(1024, Math.max(1, maxEntries / 10));
            int removed = 0;
            Iterator<String> keys = map.keySet().iterator();
            while (keys.hasNext() && removed < toRemove) {
                keys.next();
                keys.remove();
                removed++;
            }
        } finally {
            evictionInProgress.set(false);
        }
    }
}
