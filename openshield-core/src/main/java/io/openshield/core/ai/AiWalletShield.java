package io.openshield.core.ai;

import io.openshield.core.internal.BoundedTtlStore;

import java.time.Clock;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Module 4B — AI Wallet &amp; Denial-of-Wallet Circuit Breaker.
 * <p>
 * Tracks LLM token spend in micro-currency units ({@code 1 EUR/USD = 1_000_000 micros})
 * with two independent circuit breakers:
 * <ol>
 *   <li><strong>Per-Actor Daily Spend Limit</strong>: stops one user/tenant from draining budget.</li>
 *   <li><strong>Global Daily Hard Kill-Switch</strong>: stops a distributed multi-IP botnet from
 *       burning thousands of euros in cloud AI credits overnight.</li>
 * </ol>
 */
public final class AiWalletShield {

    public enum RejectReason {
        NONE,
        ACTOR_DAILY_BUDGET_EXCEEDED,
        GLOBAL_DAILY_KILL_SWITCH_TRIPPED
    }

    public record ReservationDecision(
            boolean allowed,
            RejectReason rejectReason,
            long reservedMicros,
            long actorSpentTodayMicros,
            long globalSpentTodayMicros
    ) {
    }

    private final long inputMicrosPerMillionTokens;
    private final long outputMicrosPerMillionTokens;
    private final long maxActorDailyMicros;
    private final long maxGlobalDailyMicros;
    private final Clock clock;

    private final BoundedTtlStore<AtomicLong> actorDailySpend;
    private volatile LocalDate currentGlobalUtcDay;
    private final AtomicLong globalDailySpendMicros = new AtomicLong(0L);

    public AiWalletShield(
            long inputMicrosPerMillionTokens,
            long outputMicrosPerMillionTokens,
            long maxActorDailyMicros,
            long maxGlobalDailyMicros,
            int maxTrackedActors,
            Clock clock
    ) {
        this.inputMicrosPerMillionTokens = Math.max(1L, inputMicrosPerMillionTokens);
        this.outputMicrosPerMillionTokens = Math.max(1L, outputMicrosPerMillionTokens);
        this.maxActorDailyMicros = Math.max(1_000L, maxActorDailyMicros);
        this.maxGlobalDailyMicros = Math.max(this.maxActorDailyMicros, maxGlobalDailyMicros);
        this.clock = (clock == null) ? Clock.systemUTC() : clock;
        this.actorDailySpend = new BoundedTtlStore<>(Math.max(256, maxTrackedActors));
        this.currentGlobalUtcDay = LocalDate.now(this.clock.withZone(ZoneOffset.UTC));
    }

    public long estimateMicros(long inputTokens, long outputTokens) {
        long inCost = (Math.max(0L, inputTokens) * inputMicrosPerMillionTokens + 999_999L) / 1_000_000L;
        long outCost = (Math.max(0L, outputTokens) * outputMicrosPerMillionTokens + 999_999L) / 1_000_000L;
        return Math.max(1L, inCost + outCost);
    }

    /**
     * Atomically reserves estimated micro-currency spend BEFORE calling the upstream LLM API.
     */
    public ReservationDecision tryReserve(String actorId, long estimatedInputTokens, long maxOutputTokens) {
        long nowMillis = clock.millis();
        LocalDate today = rotateGlobalDayIfNeeded();
        long costMicros = estimateMicros(estimatedInputTokens, maxOutputTokens);

        // 1. Global Daily Hard Kill-Switch check
        long globalAfter = globalDailySpendMicros.addAndGet(costMicros);
        if (globalAfter > maxGlobalDailyMicros) {
            long rolledBack = globalDailySpendMicros.addAndGet(-costMicros);
            return new ReservationDecision(
                    false,
                    RejectReason.GLOBAL_DAILY_KILL_SWITCH_TRIPPED,
                    0L,
                    0L,
                    Math.max(0L, rolledBack)
            );
        }

        // 2. Per-Actor Daily Budget check
        String safeActor = (actorId == null || actorId.isBlank()) ? "anonymous" : actorId.trim();
        String actorKey = today + ":" + safeActor;
        AtomicBoolean actorAllowed = new AtomicBoolean(false);
        long[] actorTotalHolder = {0L};

        actorDailySpend.compute(actorKey, nowMillis, (k, existing) -> {
            AtomicLong counter = (existing != null) ? existing : new AtomicLong(0L);
            long next = counter.addAndGet(costMicros);
            if (next > maxActorDailyMicros) {
                long before = counter.addAndGet(-costMicros);
                actorAllowed.set(false);
                actorTotalHolder[0] = Math.max(0L, before);
            } else {
                actorAllowed.set(true);
                actorTotalHolder[0] = next;
            }
            return new BoundedTtlStore.ExpiringValue<>(counter, nowMillis + 90_000_000L);
        });

        if (!actorAllowed.get()) {
            long rolledBackGlobal = globalDailySpendMicros.addAndGet(-costMicros);
            return new ReservationDecision(
                    false,
                    RejectReason.ACTOR_DAILY_BUDGET_EXCEEDED,
                    0L,
                    actorTotalHolder[0],
                    Math.max(0L, rolledBackGlobal)
            );
        }

        return new ReservationDecision(
                true,
                RejectReason.NONE,
                costMicros,
                actorTotalHolder[0],
                globalAfter
        );
    }

    /**
     * Reconciles actual token usage returned by the LLM against the upfront reservation,
     * refunding unused output token budget automatically.
     */
    public void settleActualUsage(
            String actorId,
            long reservedMicros,
            long actualInputTokens,
            long actualOutputTokens
    ) {
        if (reservedMicros <= 0L) {
            return;
        }
        long actualMicros = estimateMicros(actualInputTokens, actualOutputTokens);
        long delta = actualMicros - reservedMicros;
        if (delta == 0L) {
            return;
        }
        LocalDate today = rotateGlobalDayIfNeeded();
        globalDailySpendMicros.updateAndGet(cur -> Math.max(0L, cur + delta));

        String safeActor = (actorId == null || actorId.isBlank()) ? "anonymous" : actorId.trim();
        AtomicLong counter = actorDailySpend.getIfPresent(today + ":" + safeActor, clock.millis());
        if (counter != null) {
            counter.updateAndGet(cur -> Math.max(0L, cur + delta));
        }
    }

    public long globalSpentTodayMicros() {
        rotateGlobalDayIfNeeded();
        return globalDailySpendMicros.get();
    }

    public long maxGlobalDailyMicros() {
        return maxGlobalDailyMicros;
    }

    private LocalDate rotateGlobalDayIfNeeded() {
        LocalDate today = LocalDate.now(clock.withZone(ZoneOffset.UTC));
        if (!today.equals(currentGlobalUtcDay)) {
            synchronized (this) {
                if (!today.equals(currentGlobalUtcDay)) {
                    currentGlobalUtcDay = today;
                    globalDailySpendMicros.set(0L);
                }
            }
        }
        return today;
    }
}
