package io.openshield.core.ai;

import io.openshield.core.internal.BoundedTtlStore;

import java.security.SecureRandom;
import java.time.Clock;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.HexFormat;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import java.util.concurrent.atomic.LongAdder;

/**
 * Module 4B — AI Wallet &amp; Denial-of-Wallet Circuit Breaker.
 * <p>
 * Tracks LLM token spend in micro-currency units ({@code 1 EUR/USD = 1_000_000 micros})
 * with two independent per-instance circuit breakers:
 * <ol>
 *   <li><strong>Per-Actor Daily Spend Limit</strong>: stops one user/tenant from draining budget.</li>
 *   <li><strong>Global Daily Hard Kill-Switch</strong>: stops a distributed multi-IP botnet from
 *       burning thousands of euros in cloud AI credits overnight.</li>
 * </ol>
 * <p>
 * Since {@code v1.2.0}, reservations carry a unique {@code reservationId} backed by an atomic
 * state machine ({@code RESERVED -> SETTLED | RELEASED}) and an atomic {@code GlobalDayState}
 * reference so duplicate settlements/retries are strictly idempotent and UTC midnight rollovers
 * can never bleed charges or rollbacks across day boundaries.
 */
public final class AiWalletShield {

    public static final long DEFAULT_RESERVATION_TTL_MILLIS = 1_800_000L; // 30 minutes
    private static final long DAILY_ACTOR_TTL_MILLIS = 90_000_000L; // 25 hours
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    public enum RejectReason {
        NONE,
        ACTOR_DAILY_BUDGET_EXCEEDED,
        GLOBAL_DAILY_KILL_SWITCH_TRIPPED
    }

    public enum ReservationState {
        RESERVED,
        SETTLED,
        RELEASED
    }

    public record ReservationDecision(
            boolean allowed,
            RejectReason rejectReason,
            long reservedMicros,
            long actorSpentTodayMicros,
            long globalSpentTodayMicros,
            String reservationId
    ) {
        /**
         * Backwards-compatible constructor for pre-v1.2.0 callers.
         */
        public ReservationDecision(
                boolean allowed,
                RejectReason rejectReason,
                long reservedMicros,
                long actorSpentTodayMicros,
                long globalSpentTodayMicros
        ) {
            this(allowed, rejectReason, reservedMicros, actorSpentTodayMicros, globalSpentTodayMicros, null);
        }
    }

    private record GlobalDayState(LocalDate utcDay, AtomicLong spentMicros) {
    }

    private record PendingReservation(
            String reservationId,
            GlobalDayState globalState,
            AtomicLong actorCounter,
            long reservedMicros,
            AtomicReference<ReservationState> state
    ) {
    }

    private final long inputMicrosPerMillionTokens;
    private final long outputMicrosPerMillionTokens;
    private final long maxActorDailyMicros;
    private final long maxGlobalDailyMicros;
    private final long reservationTtlMillis;
    private final Clock clock;

    private final BoundedTtlStore<AtomicLong> actorDailySpend;
    private final BoundedTtlStore<PendingReservation> activeReservations;
    private final AtomicReference<GlobalDayState> globalDayState;
    private final LongAdder rejectedReservations = new LongAdder();
    private final LongAdder duplicateOrExpiredSettlementsIgnored = new LongAdder();

    public AiWalletShield(
            long inputMicrosPerMillionTokens,
            long outputMicrosPerMillionTokens,
            long maxActorDailyMicros,
            long maxGlobalDailyMicros,
            int maxTrackedActors,
            Clock clock
    ) {
        this(
                inputMicrosPerMillionTokens,
                outputMicrosPerMillionTokens,
                maxActorDailyMicros,
                maxGlobalDailyMicros,
                maxTrackedActors,
                DEFAULT_RESERVATION_TTL_MILLIS,
                clock
        );
    }

    public AiWalletShield(
            long inputMicrosPerMillionTokens,
            long outputMicrosPerMillionTokens,
            long maxActorDailyMicros,
            long maxGlobalDailyMicros,
            int maxTrackedActors,
            long reservationTtlMillis,
            Clock clock
    ) {
        this.inputMicrosPerMillionTokens = Math.max(1L, inputMicrosPerMillionTokens);
        this.outputMicrosPerMillionTokens = Math.max(1L, outputMicrosPerMillionTokens);
        this.maxActorDailyMicros = Math.max(1_000L, maxActorDailyMicros);
        this.maxGlobalDailyMicros = Math.max(this.maxActorDailyMicros, maxGlobalDailyMicros);
        this.reservationTtlMillis = Math.max(10_000L, reservationTtlMillis);
        this.clock = (clock == null) ? Clock.systemUTC() : clock;
        int boundedActors = Math.max(256, maxTrackedActors);
        this.actorDailySpend = new BoundedTtlStore<>(boundedActors);
        this.activeReservations = new BoundedTtlStore<>(Math.max(1024, boundedActors));
        LocalDate initialDay = LocalDate.now(this.clock.withZone(ZoneOffset.UTC));
        this.globalDayState = new AtomicReference<>(new GlobalDayState(initialDay, new AtomicLong(0L)));
    }

    public long estimateMicros(long inputTokens, long outputTokens) {
        long inCost = (Math.max(0L, inputTokens) * inputMicrosPerMillionTokens + 999_999L) / 1_000_000L;
        long outCost = (Math.max(0L, outputTokens) * outputMicrosPerMillionTokens + 999_999L) / 1_000_000L;
        return Math.max(1L, inCost + outCost);
    }

    /**
     * Atomically reserves estimated micro-currency spend BEFORE calling the upstream LLM API.
     * The returned {@link ReservationDecision#reservationId()} should be passed to
     * {@link #settleReservation(String, long, long)} or {@link #releaseReservation(String)}.
     */
    public ReservationDecision tryReserve(String actorId, long estimatedInputTokens, long maxOutputTokens) {
        long nowMillis = clock.millis();
        GlobalDayState dayState = getOrRotateGlobalDayState();
        LocalDate today = dayState.utcDay();
        long costMicros = estimateMicros(estimatedInputTokens, maxOutputTokens);

        // 1. Global Daily Hard Kill-Switch check (bound strictly to `dayState`, never bleeds across UTC midnight)
        long globalAfter = dayState.spentMicros().addAndGet(costMicros);
        if (globalAfter > maxGlobalDailyMicros) {
            long rolledBack = dayState.spentMicros().updateAndGet(cur -> Math.max(0L, cur - costMicros));
            rejectedReservations.increment();
            return new ReservationDecision(
                    false,
                    RejectReason.GLOBAL_DAILY_KILL_SWITCH_TRIPPED,
                    0L,
                    0L,
                    rolledBack,
                    null
            );
        }

        // 2. Per-Actor Daily Budget check
        String safeActor = (actorId == null || actorId.isBlank()) ? "anonymous" : actorId.trim();
        String actorKey = today + ":" + safeActor;
        AtomicBoolean actorAllowed = new AtomicBoolean(false);
        long[] actorTotalHolder = {0L};
        AtomicLong[] actorCounterHolder = {null};

        actorDailySpend.compute(actorKey, nowMillis, (k, existing) -> {
            AtomicLong counter = (existing != null) ? existing : new AtomicLong(0L);
            long next = counter.addAndGet(costMicros);
            if (next > maxActorDailyMicros) {
                long before = counter.updateAndGet(cur -> Math.max(0L, cur - costMicros));
                actorAllowed.set(false);
                actorTotalHolder[0] = before;
            } else {
                actorAllowed.set(true);
                actorTotalHolder[0] = next;
                actorCounterHolder[0] = counter;
            }
            return new BoundedTtlStore.ExpiringValue<>(counter, nowMillis + DAILY_ACTOR_TTL_MILLIS);
        });

        if (!actorAllowed.get()) {
            // Rollback applies exclusively to `dayState` (original day), never making next day's bucket negative.
            long rolledBackGlobal = dayState.spentMicros().updateAndGet(cur -> Math.max(0L, cur - costMicros));
            rejectedReservations.increment();
            return new ReservationDecision(
                    false,
                    RejectReason.ACTOR_DAILY_BUDGET_EXCEEDED,
                    0L,
                    actorTotalHolder[0],
                    rolledBackGlobal,
                    null
            );
        }

        String reservationId = generateReservationId();
        PendingReservation pending = new PendingReservation(
                reservationId,
                dayState,
                actorCounterHolder[0],
                costMicros,
                new AtomicReference<>(ReservationState.RESERVED)
        );
        activeReservations.compute(
                reservationId,
                nowMillis,
                (k, existing) -> new BoundedTtlStore.ExpiringValue<>(pending, nowMillis + reservationTtlMillis)
        );

        return new ReservationDecision(
                true,
                RejectReason.NONE,
                costMicros,
                actorTotalHolder[0],
                globalAfter,
                reservationId
        );
    }

    /**
     * Atomically and idempotently reconciles actual token usage returned by the LLM against
     * a prior {@link #tryReserve(String, long, long)} call.
     * <p>
     * Returns {@code true} if the reservation transitioned {@code RESERVED -> SETTLED} and budget
     * was reconciled; returns {@code false} (fail-safe no-op, preserving the reserved charge) if
     * the {@code reservationId} is null, unknown, expired, or already settled/released.
     */
    public boolean settleReservation(String reservationId, long actualInputTokens, long actualOutputTokens) {
        if (reservationId == null || reservationId.isBlank()) {
            duplicateOrExpiredSettlementsIgnored.increment();
            return false;
        }
        String key = reservationId.trim();
        PendingReservation pending = activeReservations.getIfPresent(key, clock.millis());
        if (pending == null || !pending.state().compareAndSet(ReservationState.RESERVED, ReservationState.SETTLED)) {
            duplicateOrExpiredSettlementsIgnored.increment();
            return false;
        }
        activeReservations.remove(key);

        long actualMicros = estimateMicros(actualInputTokens, actualOutputTokens);
        long delta = actualMicros - pending.reservedMicros();
        if (delta != 0L) {
            pending.globalState().spentMicros().updateAndGet(cur -> Math.max(0L, cur + delta));
            if (pending.actorCounter() != null) {
                pending.actorCounter().updateAndGet(cur -> Math.max(0L, cur + delta));
            }
        }
        return true;
    }

    /**
     * Atomically and idempotently releases an unused reservation (e.g. when the upstream LLM HTTP
     * request fails before consuming tokens), refunding the full {@code reservedMicros} exactly once.
     */
    public boolean releaseReservation(String reservationId) {
        if (reservationId == null || reservationId.isBlank()) {
            duplicateOrExpiredSettlementsIgnored.increment();
            return false;
        }
        String key = reservationId.trim();
        PendingReservation pending = activeReservations.getIfPresent(key, clock.millis());
        if (pending == null || !pending.state().compareAndSet(ReservationState.RESERVED, ReservationState.RELEASED)) {
            duplicateOrExpiredSettlementsIgnored.increment();
            return false;
        }
        activeReservations.remove(key);

        long refund = pending.reservedMicros();
        pending.globalState().spentMicros().updateAndGet(cur -> Math.max(0L, cur - refund));
        if (pending.actorCounter() != null) {
            pending.actorCounter().updateAndGet(cur -> Math.max(0L, cur - refund));
        }
        return true;
    }

    /**
     * Legacy non-idempotent settlement overload kept for backwards compatibility with pre-v1.2.0 callers.
     * Prefer {@link #settleReservation(String, long, long)} with {@link ReservationDecision#reservationId()}.
     */
    @Deprecated(since = "1.2.0")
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
        GlobalDayState dayState = getOrRotateGlobalDayState();
        dayState.spentMicros().updateAndGet(cur -> Math.max(0L, cur + delta));

        String safeActor = (actorId == null || actorId.isBlank()) ? "anonymous" : actorId.trim();
        AtomicLong counter = actorDailySpend.getIfPresent(dayState.utcDay() + ":" + safeActor, clock.millis());
        if (counter != null) {
            counter.updateAndGet(cur -> Math.max(0L, cur + delta));
        }
    }

    public long globalSpentTodayMicros() {
        return getOrRotateGlobalDayState().spentMicros().get();
    }

    public long maxGlobalDailyMicros() {
        return maxGlobalDailyMicros;
    }

    public long rejectedReservations() {
        return rejectedReservations.sum();
    }

    public long duplicateOrExpiredSettlementsIgnored() {
        return duplicateOrExpiredSettlementsIgnored.sum();
    }

    public long totalStoreEvictions() {
        return actorDailySpend.totalEvictions() + activeReservations.totalEvictions();
    }

    private GlobalDayState getOrRotateGlobalDayState() {
        LocalDate today = LocalDate.now(clock.withZone(ZoneOffset.UTC));
        GlobalDayState current = globalDayState.get();
        if (current.utcDay().equals(today)) {
            return current;
        }
        return globalDayState.updateAndGet(
                cur -> cur.utcDay().equals(today) ? cur : new GlobalDayState(today, new AtomicLong(0L))
        );
    }

    private static String generateReservationId() {
        byte[] bytes = new byte[12];
        SECURE_RANDOM.nextBytes(bytes);
        return "res_" + HexFormat.of().formatHex(bytes);
    }
}
