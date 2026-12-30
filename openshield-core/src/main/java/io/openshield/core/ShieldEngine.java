package io.openshield.core;

import io.openshield.core.internal.HoneypotMatcher;
import io.openshield.core.internal.QuarantineRegistry;
import io.openshield.core.internal.ShieldMetricsRecorder;
import io.openshield.core.internal.SlidingWindowCounter;
import io.openshield.core.internal.TokenBucketStore;
import io.openshield.core.privacy.PrivacyIpHasher;
import io.openshield.core.telemetry.SecurityEvent;
import io.openshield.core.telemetry.SecurityEventSink;
import io.openshield.core.telemetry.SecurityEventType;
import io.openshield.core.telemetry.ShieldMetricsSnapshot;

import java.time.Clock;
import java.time.Instant;
import java.util.Locale;
import java.util.Objects;

/**
 * Core zero-latency decision engine for OpenShield:
 * <ul>
 *   <li>Module 1: Deception Honeypots, Path Traversal, Pre-Auth Burst Guard, Enumeration Auto-Quarantine</li>
 *   <li>Module 2: Cost-Weighted Token Buckets &amp; Cryptographic Trusted-Tier Immunity</li>
 * </ul>
 */
public final class ShieldEngine {

    public record QuotaDecision(
            ShieldDecision decision,
            int limitCapacity,
            int remainingTokens
    ) {
    }

    private final ShieldConfig config;
    private final Clock clock;
    private final SecurityEventSink eventSink;
    private final PrivacyIpHasher ipHasher;
    private final HoneypotMatcher honeypotMatcher;
    private final QuarantineRegistry quarantineRegistry;
    private final SlidingWindowCounter preAuthBurstCounter;
    private final SlidingWindowCounter suspiciousErrorCounter;
    private final TokenBucketStore tokenBucketStore;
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
        this.tokenBucketStore = new TokenBucketStore(config.maxTrackedActors());
        this.metricsRecorder = new ShieldMetricsRecorder(Instant.now(this.clock));
    }

    public ShieldConfig config() {
        return config;
    }

    public ShieldMetricsSnapshot snapshot() {
        return metricsRecorder.snapshot(config.enabled(), config.mode(), Instant.now(clock));
    }

    /**
     * Stage 1 (Pre-Auth): evaluates Honeypots, Path Traversal, Pre-Auth bursts, and (when no Bearer
     * credentials are being verified downstream) active IP quarantines.
     */
    public ShieldDecision evaluateRequest(ShieldRequestContext context) {
        return evaluatePreAuth(context, false);
    }

    /**
     * Stage 1 (Pre-Auth with optional deferred IP quarantine when a Bearer token is present).
     * <p>
     * Deferring IP quarantine check until after JWT verification ensures a verified
     * {@link ActorTier#TRUSTED} professional (e.g., a doctor on a shared hospital Wi-Fi)
     * is NEVER locked out if a guest on the same NAT IP triggered an IP quarantine.
     */
    public ShieldDecision evaluatePreAuth(ShieldRequestContext context, boolean deferIpQuarantineToPostAuth) {
        if (!config.enabled() || context == null) {
            return ShieldDecision.allow();
        }
        if ("OPTIONS".equals(context.method())) {
            return ShieldDecision.allow();
        }

        metricsRecorder.recordEvaluation();
        long nowMillis = clock.millis();
        String ipKey = ipActorKey(context.clientIp());

        // 1. Check active quarantine unless deferred to Post-Auth for Bearer token role inspection
        //    (already-verified TRUSTED actors are immune to shared-IP NAT quarantines).
        if (!deferIpQuarantineToPostAuth && context.actorTier() != ActorTier.TRUSTED) {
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
        }

        // 2. Inspect path traversal and honeypot traps (no legitimate user browser ever requests /.env or /../).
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

        if (honeypotMatcher.isSafeExcludedPath(context.rawPath())) {
            return ShieldDecision.allow();
        }

        // 3. Pre-Auth Sliding-Window Burst Guard (protects JWT verifier CPU from raw packet floods).
        if (config.preAuthBurstEnabled() && context.actorTier() != ActorTier.TRUSTED) {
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
     * Stage 2 (Post-Auth): runs after cryptographic JWT authentication has resolved {@link ActorTier}.
     * Enforces deferred quarantines on non-trusted actors and evaluates Cost-Weighted Token Buckets.
     */
    public QuotaDecision evaluatePostAuthQuota(ShieldRequestContext context) {
        return evaluatePostAuthQuota(context, null, 0);
    }

    /**
     * Stage 2 (Post-Auth / Explicit Endpoint Cost Override, e.g. via {@code @ShieldQuota}).
     */
    public QuotaDecision evaluatePostAuthQuota(
            ShieldRequestContext context,
            String explicitBucketName,
            int explicitCostOverride
    ) {
        if (!config.enabled() || context == null || "OPTIONS".equals(context.method())) {
            return new QuotaDecision(ShieldDecision.allow(), 0, 0);
        }

        long nowMillis = clock.millis();
        ActorTier tier = context.actorTier();
        String ipKey = ipActorKey(context.clientIp());

        // 1. Verified TRUSTED roles (e.g. ROLE_DOCTOR, ROLE_ADMIN) bypass shared-IP NAT quarantines!
        //    Non-trusted callers (anonymous or standard patients/free accounts) still respect quarantines.
        if (tier != ActorTier.TRUSTED) {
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
                return new QuotaDecision(decision, 0, 0);
            }
        }

        if (!config.costQuotasEnabled() || honeypotMatcher.isSafeExcludedPath(context.rawPath())) {
            return new QuotaDecision(ShieldDecision.allow(), 0, 0);
        }

        // 2. Resolve actor identity key (authenticated users are isolated by userId, NEVER lumped by shared clinic Wi-Fi IP!)
        String actorBaseKey = (context.authenticatedActorId() != null)
                ? userActorKey(context.authenticatedActorId())
                : ipKey;

        // 3. Match route cost rule (or explicit @ShieldQuota override)
        RouteQuotaRule matchedRoute = findMatchingRouteRule(context.method(), context.rawPath());
        int cost = (explicitCostOverride > 0)
                ? explicitCostOverride
                : (matchedRoute != null ? matchedRoute.cost() : 1);

        // 3a. If the route has a dedicated isolated bucket (e.g. public signup/lead form), evaluate it for non-trusted actors
        if (matchedRoute != null && matchedRoute.dedicatedBucket() != null && tier != ActorTier.TRUSTED) {
            TierQuotaConfig dedicated = matchedRoute.dedicatedBucket();
            String dedicatedKey = "route:" + matchedRoute.name() + ":" + actorBaseKey;
            TokenBucketStore.ConsumeResult res = tokenBucketStore.tryConsume(
                    dedicatedKey,
                    dedicated.capacity(),
                    dedicated.refillPerSecond(),
                    cost,
                    nowMillis
            );
            if (!res.allowed()) {
                String rule = "dedicated-quota:" + matchedRoute.name() + "(cost=" + cost + ")";
                ShieldDecision violation = ShieldDecision.violation(
                        config.mode(),
                        BlockReason.COST_QUOTA_EXCEEDED,
                        429,
                        res.retryAfterSeconds(),
                        1,
                        rule
                );
                metricsRecorder.recordViolation(BlockReason.COST_QUOTA_EXCEEDED, !violation.allowed());
                emitEvent(
                        SecurityEventType.COST_QUOTA_EXCEEDED,
                        BlockReason.COST_QUOTA_EXCEEDED,
                        context,
                        1,
                        res.retryAfterSeconds(),
                        rule,
                        nowMillis
                );
                return new QuotaDecision(violation, res.limitCapacity(), res.remainingTokens());
            }
        }

        // 3b. Evaluate main tier Token Bucket
        TierQuotaConfig tierQuota = config.quotaForTier(tier);
        String tierBucketKey = "tier:" + tier.name() + ":" + actorBaseKey;
        TokenBucketStore.ConsumeResult tierRes = tokenBucketStore.tryConsume(
                tierBucketKey,
                tierQuota.capacity(),
                tierQuota.refillPerSecond(),
                cost,
                nowMillis
        );

        if (!tierRes.allowed()) {
            String ruleLabel = (explicitBucketName != null && !explicitBucketName.isBlank())
                    ? explicitBucketName
                    : (matchedRoute != null ? matchedRoute.name() : "default");
            String rule = "tier-quota:" + tier.name().toLowerCase(Locale.ROOT) + ":" + ruleLabel + "(cost=" + cost + ")";

            // TRUSTED tier with ALERT_ONLY: 100% guarantee to NEVER block human professionals!
            if (tier == ActorTier.TRUSTED && config.trustedQuotaBehavior() == TrustedQuotaBehavior.ALERT_ONLY) {
                metricsRecorder.recordViolation(BlockReason.TRUSTED_ANOMALY_OBSERVED, false);
                emitEvent(
                        SecurityEventType.TRUSTED_ACTOR_ANOMALY,
                        BlockReason.TRUSTED_ANOMALY_OBSERVED,
                        context,
                        1,
                        tierRes.retryAfterSeconds(),
                        rule,
                        nowMillis
                );
                return new QuotaDecision(ShieldDecision.allow(), tierRes.limitCapacity(), 0);
            }

            ShieldDecision violation = ShieldDecision.violation(
                    config.mode(),
                    BlockReason.COST_QUOTA_EXCEEDED,
                    429,
                    tierRes.retryAfterSeconds(),
                    1,
                    rule
            );
            metricsRecorder.recordViolation(BlockReason.COST_QUOTA_EXCEEDED, !violation.allowed());
            emitEvent(
                    SecurityEventType.COST_QUOTA_EXCEEDED,
                    BlockReason.COST_QUOTA_EXCEEDED,
                    context,
                    1,
                    tierRes.retryAfterSeconds(),
                    rule,
                    nowMillis
            );
            return new QuotaDecision(violation, tierRes.limitCapacity(), tierRes.remainingTokens());
        }

        return new QuotaDecision(ShieldDecision.allow(), tierRes.limitCapacity(), tierRes.remainingTokens());
    }

    /**
     * Stage 3 (Post-Response): tracks 401/403/404 enumeration storms on non-trusted actors.
     * Verified {@link ActorTier#TRUSTED} professionals are immune so stale bookmarks or
     * revoked external files never quarantine a doctor or their clinic's shared Wi-Fi.
     */
    public void recordResponseStatus(ShieldRequestContext context, int httpStatus) {
        if (!config.enabled() || !config.autoQuarantineEnabled() || context == null) {
            return;
        }
        if (context.actorTier() == ActorTier.TRUSTED) {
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

    public void pardonIp(String clientIp) {
        if (clientIp != null && !clientIp.isBlank()) {
            String key = ipActorKey(clientIp.trim());
            quarantineRegistry.pardon(key);
            suspiciousErrorCounter.reset(key);
        }
    }

    private RouteQuotaRule findMatchingRouteRule(String method, String rawPath) {
        if (config.routeQuotaRules().isEmpty()) {
            return null;
        }
        int qIdx = rawPath.indexOf('?');
        String cleanPath = ((qIdx >= 0) ? rawPath.substring(0, qIdx) : rawPath).toLowerCase(Locale.ROOT);
        for (RouteQuotaRule rule : config.routeQuotaRules()) {
            if (rule.matches(method, cleanPath)) {
                return rule;
            }
        }
        return null;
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
                (reason != BlockReason.TRUSTED_ANOMALY_OBSERVED) && (config.mode() == ShieldMode.ENFORCE),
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
