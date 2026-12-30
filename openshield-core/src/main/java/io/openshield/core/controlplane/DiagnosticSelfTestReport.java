package io.openshield.core.controlplane;

import java.time.Instant;
import java.util.List;

/**
 * Module 5 — Non-destructive, isolated 5-Ring Diagnostic Self-Test verification result.
 */
public record DiagnosticSelfTestReport(
        boolean allPassed,
        int passedCount,
        int totalCount,
        long totalDurationMicros,
        Instant executedAt,
        List<ProbeResult> probes
) {

    public record ProbeResult(
            String id,
            String ring,
            String attackVector,
            String expectedOutcome,
            String actualOutcome,
            boolean passed,
            long durationMicros
    ) {
    }
}
