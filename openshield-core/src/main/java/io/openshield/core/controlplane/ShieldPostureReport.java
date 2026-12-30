package io.openshield.core.controlplane;

import io.openshield.core.ShieldMode;

import java.time.Instant;
import java.util.List;

/**
 * Module 5 — Live Security Posture Score and 5-Ring Defense Coverage Matrix.
 */
public record ShieldPostureReport(
        int score,
        String grade,
        ShieldMode activeMode,
        boolean underAttackLockdown,
        int allowlistedIpCount,
        long aiGlobalSpentTodayMicros,
        long aiGlobalDailyLimitMicros,
        boolean cloudSyncConfigured,
        Instant evaluatedAt,
        List<DefenseRingStatus> rings,
        List<String> recommendations
) {

    public record DefenseRingStatus(
            String id,
            String title,
            boolean active,
            String statusLabel,
            String owaspMapping,
            String gdprMapping
    ) {
    }
}
