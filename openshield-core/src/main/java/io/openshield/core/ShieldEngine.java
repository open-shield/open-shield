package io.openshield.core;

import io.openshield.core.internal.HoneypotMatcher;
import io.openshield.core.internal.QuarantineRegistry;
import io.openshield.core.internal.ShieldMetricsRecorder;
import io.openshield.core.internal.SlidingWindowCounter;
import io.openshield.core.privacy.PrivacyIpHasher;
import io.openshield.core.telemetry.SecurityEvent;
import io.openshield.core.telemetry.SecurityEventSink;
import io.openshield.core.telemetry.SecurityEventType;
import io.openshield.core.telemetry.ShieldMetricsSnapshot;

import java.time.Clock;
import java.time.Instant;
import java.util.Objects;

/**
 * Core zero-latency decision engine for OpenShield (Module 1: Deception, Burst Guard & Auto-Quarantine).
 * <p>
 * Thread-safe, lock-free on hot paths, and strictly bounded in memory.
 */
public final class ShieldEngine {

    private final ShieldConfig config;
    private final Clock clock;
    private final SecurityEventSink eventSink;
    private final PrivacyIpHasher ipHasher;
    private final HoneypotMatcher honeypotMatcher;
    private final QuarantineRegistry quarantineRegistry;
    private final SlidingWindowCounter preAuthBurstCounter;
    private final SlidingWindowCounter suspiciousErrorCounter;
    private final ShieldMetricsRecorder metricsRecorder;

    public ShieldEngine(ShieldConfig config) {
        this(config, SecurityEventSink.NO_OP, Clock.systemUTC());
    }

    public ShieldEngine(ShieldConfig config, SecurityEventSink eventSink, Clock clock) {
        this.config = Objects.requireNonNull(config, "config must not be null");
        this.eventSink = (eventSink == null) ? SecurityEventSink.NO_OP : eventSink;
        this.clock = (clock == null) ? Clock.systemUTC() : clock;
        this.ipHasher = new PrivacyIpHasher(config.privacySaltSeed(), this.clock);
        this.honeypotMatcher = new HoneypotMatcher(
                config.honeypotExactPaths(),
                config.honeypotPathPrefixes(),
                config.honeypotFileExtensions(),
                config.safeExcludedPaths()
        );
        this.quarantineRegistry = new QuarantineRegistry(config.maxTrackedActors());
        this.preAuthBurstCounter = new SlidingWindowCounter(
                config.preAuthBurstWindowSeconds(),
                config.maxTrackedActors()
        );
        this.suspiciousErrorCounter = new SlidingWindowCounter(
                config.autoQuarantineWindowSeconds(),
                config.maxTrackedActors()
        );
        this.metricsRecorder = new ShieldMetricsRecorder(Instant.now(this.clock));
    }

    public ShieldConfig config() {
        return config;
    }

    /**
     * Returns a zero-I/O operational metrics snapshot and recent anonymized security events.
     */
    public ShieldMetricsSnapshot snapshot() {
        return metricsRecorder.snapshot(config.enabled(), config.mode(), Instant.now(clock));
    }

    /**
     * Stage 1 (Pre-Auth / Edge-of-App): evaluates whether an incoming HTTP request should proceed.
     */
    public ShieldDecision evaluateRequest(ShieldRequestContext context) {
        if (!config.enabled() || context == null) {
            return ShieldDecision.allow();
        }
        if ("OPTIONS".equals(context.method())) {
            return ShieldDecision.allow();
        }

        metricsRecorder.recordEvaluation();
        long nowMillis = clock.millis();
        String ipKey = ipActorKey(context.clientIp());

        // 1. Check active quarantine first (IP or authenticated subject).
        QuarantineRegistry.QuarantineEntry activeBan = quarantineRegistry.findActive(ipKey, nowMillis);
        if (activeBan == null && context.authenticatedActorId() != null) {
            activeBan = quarantineRegistry.findActive(userActorKey(context.authenticatedActorId()), nowMillis);
        }
        if (activeBan != null) {
            ShieldDecision decision = ShieldDecision.violation(
                    config.mode(),
                    BlockReason.QUARANTINED,
                    403,
                    activeBan.remainingSeconds(nowMillis),
                    activeBan.strikeCount(),
                    activeBan.matchedRule()
            );
            metricsRecorder.recordViolation(BlockReason.QUARANTINED, !decision.allowed());
            return decision;
        }

        // 2. Inspect path traversal and honeypot traps (runs even before safe-path skip so /actuator/health/../../.env is caught).
        HoneypotMatcher.MatchResult trap = honeypotMatcher.inspect(context.rawPath(), config.honeypotEnabled());
        if (trap.matched()) {
            QuarantineRegistry.QuarantineEntry ban = quarantineRegistry.quarantine(
                    ipKey,
                    trap.reason(),
                    config.honeypotBanSeconds(),
                    config.honeypotBanSeconds(),
                    trap.matchedRule(),
                    nowMillis
            );
            SecurityEventType eventType = (trap.reason() == BlockReason.PATH_TRAVERSAL)
                    ? SecurityEventType.PATH_TRAVERSAL_DETECTED
                    : SecurityEventType.HONEYPOT_TRIGGERED;
            ShieldDecision decision = ShieldDecision.violation(
                    config.mode(),
                    trap.reason(),
                    config.honeypotHttpStatus(),
                    ban.lastBanDurationSeconds(),
                    ban.strikeCount(),
                    trap.matchedRule()
            );
            metricsRecorder.recordViolation(trap.reason(), !decision.allowed());
            emitEvent(eventType, trap.reason(), context, ban.strikeCount(), ban.lastBanDurationSeconds(), trap.matchedRule(), nowMillis);
            return decision;
        }

        // Skip burst counting on allowlisted health/static probes.
        if (honeypotMatcher.isSafeExcludedPath(context.rawPath())) {
            return ShieldDecision.allow();
        }

        // 3. Pre-Auth Sliding-Window Burst Guard (throttles with 429 without banning whole NAT networks for hours).
        if (config.preAuthBurstEnabled()) {
            SlidingWindowCounter.AcquireResult burst = preAuthBurstCounter.tryAcquire(
                    ipKey,
                    config.preAuthBurstMaxRequests(),
                    1,
                    nowMillis
            );
            if (!burst.allowed()) {
                String rule = "pre-auth-burst:" + config.preAuthBurstMaxRequests() + "/" + config.preAuthBurstWindowSeconds() + "s";
                ShieldDecision decision = ShieldDecision.violation(
                        config.mode(),
                        BlockReason.PRE_AUTH_BURST,
                        429,
                        burst.retryAfterSeconds(),
                        1,
                        rule
                );
                metricsRecorder.recordViolation(BlockReason.PRE_AUTH_BURST, !decision.allowed());
                emitEvent(
                        SecurityEventType.PRE_AUTH_BURST_EXCEEDED,
                        BlockReason.PRE_AUTH_BURST,
                        context,
                        1,
                        burst.retryAfterSeconds(),
                        rule,
                        nowMillis
                );
                return decision;
            }
        }

        return ShieldDecision.allow();
    }

    /**
     * Stage 2 (Post-Response): inspects downstream HTTP status codes (401/403/404)
     * to detect automated ID enumeration, BOLA/IDOR probing, and credential stuffing.
     */
    public void recordResponseStatus(ShieldRequestContext context, int httpStatus) {
        if (!config.enabled() || !config.autoQuarantineEnabled() || context == null) {
            return;
        }
        if (!isSuspiciousEnumerationStatus(httpStatus)) {
            return;
        }
        if (honeypotMatcher.isSafeExcludedPath(context.rawPath())) {
            return;
        }

        long nowMillis = clock.millis();
        String primaryKey = (context.authenticatedActorId() != null)
                ? userActorKey(context.authenticatedActorId())
                : ipActorKey(context.clientIp());

        int errorCount = suspiciousErrorCounter.recordAndEstimate(primaryKey, nowMillis);
        if (errorCount >= config.autoQuarantineMaxErrors()) {
            suspiciousErrorCounter.reset(primaryKey);
            String rule = "enumeration-errors:" + errorCount + "/" + config.autoQuarantineWindowSeconds() + "s";
            QuarantineRegistry.QuarantineEntry ban = quarantineRegistry.quarantine(
                    primaryKey,
                    BlockReason.ENUMERATION_THRESHOLD,
                    config.autoQuarantineBaseBanSeconds(),
                    config.autoQuarantineMaxBanSeconds(),
                    rule,
                    nowMillis
            );
            // Also quarantine the source IP when an authenticated account is enumerating.
            if (context.authenticatedActorId() != null) {
                quarantineRegistry.quarantine(
                        ipActorKey(context.clientIp()),
                        BlockReason.ENUMERATION_THRESHOLD,
                        config.autoQuarantineBaseBanSeconds(),
                        config.autoQuarantineMaxBanSeconds(),
                        rule,
                        nowMillis
                );
            }
            metricsRecorder.recordViolation(
                    BlockReason.ENUMERATION_THRESHOLD,
                    config.mode() == ShieldMode.ENFORCE
            );
            emitEvent(
                    SecurityEventType.ENUMERATION_QUARANTINED,
                    BlockReason.ENUMERATION_THRESHOLD,
                    context,
                    ban.strikeCount(),
                    ban.lastBanDurationSeconds(),
                    rule,
                    nowMillis
            );
        }
    }

    /**
     * Manually lifts an active quarantine for a client IP (e.g. via admin operational endpoint).
     */
    public void pardonIp(String clientIp) {
        if (clientIp != null && !clientIp.isBlank()) {
            String key = ipActorKey(clientIp.trim());
            quarantineRegistry.pardon(key);
            suspiciousErrorCounter.reset(key);
        }
    }

    private static boolean isSuspiciousEnumerationStatus(int status) {
        return status == 401 || status == 403 || status == 404;
    }

    private static String ipActorKey(String ip) {
        return "ip:" + ip;
    }

    private static String userActorKey(String userId) {
        return "usr:" + userId;
    }

    private void emitEvent(
            SecurityEventType type,
            BlockReason reason,
            ShieldRequestContext context,
            int strikeCount,
            long banSeconds,
            String matchedRule,
            long nowMillis
    ) {
        String rawIdentity = (context.authenticatedActorId() != null)
                ? context.clientIp() + "|" + context.authenticatedActorId()
                : context.clientIp();
        SecurityEvent event = new SecurityEvent(
                Instant.ofEpochMilli(nowMillis),
                type,
                reason,
                config.mode() == ShieldMode.ENFORCE,
                ipHasher.anonymize(rawIdentity),
                context.method(),
                SecurityEvent.sanitizePathForTelemetry(context.rawPath()),
                strikeCount,
                banSeconds,
                matchedRule
        );
        metricsRecorder.recordEvent(event);
        try {
            eventSink.emit(event);
        } catch (RuntimeException ignored) {
            // Telemetry sink errors must never crash or fail-closed legitimate application traffic.
        }
    }
}
