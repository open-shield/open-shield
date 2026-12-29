package io.openshield.core.internal;

import io.openshield.core.BlockReason;
import io.openshield.core.ShieldMode;
import io.openshield.core.telemetry.SecurityEvent;
import io.openshield.core.telemetry.ShieldMetricsSnapshot;

import java.time.Instant;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.LongAdder;

/**
 * Lock-minimal in-memory metrics accumulator and bounded ring-buffer of recent security events.
 * Zero database overhead even during volumetric L7 attacks.
 */
public final class ShieldMetricsRecorder {

    private static final int DEFAULT_MAX_RECENT_EVENTS = 100;

    private final Instant startedAt;
    private final int maxRecentEvents;
    private final LongAdder totalEvaluated = new LongAdder();
    private final LongAdder totalFlagged = new LongAdder();
    private final LongAdder totalBlocked = new LongAdder();
    private final EnumMap<BlockReason, LongAdder> reasonCounters = new EnumMap<>(BlockReason.class);
    private final ArrayDeque<SecurityEvent> recentRing = new ArrayDeque<>();

    public ShieldMetricsRecorder(Instant startedAt) {
        this(startedAt, DEFAULT_MAX_RECENT_EVENTS);
    }

    public ShieldMetricsRecorder(Instant startedAt, int maxRecentEvents) {
        this.startedAt = startedAt;
        this.maxRecentEvents = Math.max(10, maxRecentEvents);
        for (BlockReason reason : BlockReason.values()) {
            if (reason != BlockReason.NONE) {
                reasonCounters.put(reason, new LongAdder());
            }
        }
    }

    public void recordEvaluation() {
        totalEvaluated.increment();
    }

    public void recordViolation(BlockReason reason, boolean blocked) {
        totalFlagged.increment();
        if (blocked) {
            totalBlocked.increment();
        }
        LongAdder counter = reasonCounters.get(reason);
        if (counter != null) {
            counter.increment();
        }
    }

    public void recordEvent(SecurityEvent event) {
        if (event == null) {
            return;
        }
        synchronized (recentRing) {
            recentRing.addFirst(event);
            while (recentRing.size() > maxRecentEvents) {
                recentRing.removeLast();
            }
        }
    }

    public ShieldMetricsSnapshot snapshot(boolean enabled, ShieldMode mode, Instant now) {
        Map<BlockReason, Long> byReason = new EnumMap<>(BlockReason.class);
        for (Map.Entry<BlockReason, LongAdder> entry : reasonCounters.entrySet()) {
            byReason.put(entry.getKey(), entry.getValue().sum());
        }
        List<SecurityEvent> eventsCopy;
        synchronized (recentRing) {
            eventsCopy = new ArrayList<>(recentRing);
        }
        return new ShieldMetricsSnapshot(
                enabled,
                mode,
                startedAt,
                now,
                totalEvaluated.sum(),
                totalFlagged.sum(),
                totalBlocked.sum(),
                Map.copyOf(byReason),
                List.copyOf(eventsCopy)
        );
    }
}
