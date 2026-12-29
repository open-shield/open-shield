package io.openshield.core.telemetry;

import io.openshield.core.BlockReason;
import io.openshield.core.ShieldMode;

import java.time.Instant;
import java.util.List;
import java.util.Map;

/**
 * Point-in-time operational snapshot of an OpenShield instance for admin dashboards and monitoring.
 */
public record ShieldMetricsSnapshot(
        boolean enabled,
        ShieldMode mode,
        Instant startedAt,
        Instant capturedAt,
        long totalRequestsEvaluated,
        long totalThreatsFlagged,
        long totalRequestsBlocked,
        Map<BlockReason, Long> countsByReason,
        List<SecurityEvent> recentEvents
) {
}
