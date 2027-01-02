package io.openshield.core.telemetry;

/**
 * Low-cardinality operational health counters for OpenShield internal stores, IP resolution,
 * AI wallet settlement, and Control Plane synchronization. Never contains actor IDs, raw IPs, or PII.
 */
public record EngineHealthMetrics(
        long storeEvictions,
        long storeExpiredEvictions,
        long storeCapacitySheds,
        long invalidPeerFallbacks,
        long duplicateSettlementsIgnored,
        long syncFailures,
        long invalidResponseSignatures
) {
}
