package io.openshield.core;

import io.openshield.core.controlplane.RemoteFleetPolicy;
import io.openshield.core.internal.BoundedTtlStore;
import io.openshield.core.internal.DistinctResourceTracker;
import io.openshield.core.internal.HoneypotMatcher;
import io.openshield.core.internal.QuarantineRegistry;
import io.openshield.core.internal.RevokedSessionStore;
import io.openshield.core.internal.ShieldMetricsRecorder;
import io.openshield.core.internal.SlidingWindowCounter;
import io.openshield.core.internal.TokenBucketStore;
import io.openshield.core.privacy.ClientIpResolver;
import io.openshield.core.privacy.PrivacyIpHasher;
import io.openshield.core.telemetry.CompromisedSessionEvent;
import io.openshield.core.telemetry.CompromisedSessionHandler;
import io.openshield.core.telemetry.EngineHealthMetrics;
import io.openshield.core.telemetry.SecurityEvent;
import io.openshield.core.telemetry.SecurityEventSink;
import io.openshield.core.telemetry.SecurityEventType;
import io.openshield.core.telemetry.ShieldMetricsSnapshot;

import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Core zero-latency decision engine for OpenShield:
 * <ul>
 *   <li>Module 1: Deception Honeypots, Path Traversal, Pre-Auth Burst Guard, Enumeration Auto-Quarantine</li>
 *   <li>Module 2: Cost-Weighted Token Buckets, Shared-Wi-Fi NAT Protection, Anti-Exfiltration DLP,
 *       Instant Stateless Session Revocation &amp; User/Admin Compromise Alerts</li>
 * </ul>
 */
public final class ShieldEngine {

    public record QuotaDecision(
            ShieldDecision decision,
            int limitCapacity,
            int remainingTokens
    ) {
    }

    public record RemoteActorQuarantine(
            String actorHash,
            long expiresAtMillis,
            long banSeconds,
            String reason
    ) {
        public long remainingSeconds(long nowMillis) {
            return Math.max(1L, (expiresAtMillis - nowMillis + 999L) / 1000L);
        }
    }

    public record ActiveTemporaryRouteRule(
            String id,
            String method,
            String normalizedPathPrefix,
            int maxRequests,
            int windowSeconds,
            long expiresAtMillis,
            String reason
    ) {
    }

    private final ShieldConfig config;
    private final Clock clock;
    private final SecurityEventSink eventSink;
    private final CompromisedSessionHandler compromisedSessionHandler;
    private final PrivacyIpHasher ipHasher;
    private final HoneypotMatcher honeypotMatcher;
    private final QuarantineRegistry quarantineRegistry;
    private final RevokedSessionStore revokedSessionStore;
    private final SlidingWindowCounter preAuthBurstCounter;
    private final SlidingWindowCounter suspiciousErrorCounter;
    private final TokenBucketStore tokenBucketStore;
    private final DistinctResourceTracker distinctResourceTracker;
    private final BoundedTtlStore<List<String>> actorHashIndex;
    private final ShieldMetricsRecorder metricsRecorder;
    private volatile ShieldMode runtimeMode;
    private volatile boolean underAttackLockdown;
    private final Set<String> allowlistedIps = ConcurrentHashMap.newKeySet();
    private volatile Map<String, RemoteActorQuarantine> remoteActorQuarantines = Map.of();
    private volatile List<ActiveTemporaryRouteRule> remoteTemporaryRouteRules = List.of();
    private volatile Runnable anomalySignalListener = null;

    public ShieldEngine(ShieldConfig config) {
        this(config, SecurityEventSink.NO_OP, CompromisedSessionHandler.NO_OP, Clock.systemUTC());
    }

    public ShieldEngine(ShieldConfig config, SecurityEventSink eventSink, Clock clock) {
        this(config, eventSink, CompromisedSessionHandler.NO_OP, clock);
    }

    public ShieldEngine(
            ShieldConfig config,
            SecurityEventSink eventSink,
            CompromisedSessionHandler compromisedSessionHandler,
            Clock clock
    ) {
        this.config = Objects.requireNonNull(config, "config must not be null");
        this.eventSink = (eventSink == null) ? SecurityEventSink.NO_OP : eventSink;
        this.compromisedSessionHandler = (compromisedSessionHandler == null)
                ? CompromisedSessionHandler.NO_OP
                : compromisedSessionHandler;
        this.clock = (clock == null) ? Clock.systemUTC() : clock;
        this.ipHasher = new PrivacyIpHasher(config.privacySaltSeed(), this.clock);
        this.honeypotMatcher = new HoneypotMatcher(
                config.honeypotExactPaths(),
                config.honeypotPathPrefixes(),
                config.honeypotFileExtensions(),
                config.safeExcludedPaths()
        );
        this.quarantineRegistry = new QuarantineRegistry(config.maxTrackedActors());
        this.revokedSessionStore = new RevokedSessionStore(
                config.maxTrackedActors(),
                config.revokedSessionRetentionSeconds()
        );
        this.preAuthBurstCounter = new SlidingWindowCounter(
                config.preAuthBurstWindowSeconds(),
                config.maxTrackedActors()
        );
        this.suspiciousErrorCounter = new SlidingWindowCounter(
                config.autoQuarantineWindowSeconds(),
                config.maxTrackedActors()
        );
        this.tokenBucketStore = new TokenBucketStore(config.maxTrackedActors());
        this.distinctResourceTracker = new DistinctResourceTracker(
                config.exfiltrationWindowSeconds(),
                config.exfiltrationMaxDistinctResources(),
                config.maxTrackedActors()
        );
        this.actorHashIndex = new BoundedTtlStore<>(config.maxTrackedActors());
        this.metricsRecorder = new ShieldMetricsRecorder(Instant.now(this.clock));
        this.runtimeMode = this.config.mode();
        this.underAttackLockdown = false;
    }

    public ShieldConfig config() {
        return config;
    }

    public ShieldMode currentMode() {
        return runtimeMode;
    }

    public void setRuntimeMode(ShieldMode newMode) {
        if (newMode != null) {
            this.runtimeMode = newMode;
        }
    }

    public boolean isUnderAttackLockdown() {
        return underAttackLockdown;
    }

    public void setUnderAttackLockdown(boolean underAttackLockdown) {
        this.underAttackLockdown = underAttackLockdown;
    }

    public void allowlistIp(String clientIp) {
        if (clientIp != null && !clientIp.isBlank()) {
            String canonical = canonicalizeOrTrimIp(clientIp);
            allowlistedIps.add(canonical);
            pardonIp(canonical);
        }
    }

    public void removeAllowlistedIp(String clientIp) {
        if (clientIp != null && !clientIp.isBlank()) {
            allowlistedIps.remove(canonicalizeOrTrimIp(clientIp));
        }
    }

    public Set<String> allowlistedIps() {
        return Set.copyOf(allowlistedIps);
    }

    public boolean isAllowlistedIp(String clientIp) {
        return clientIp != null && allowlistedIps.contains(canonicalizeOrTrimIp(clientIp));
    }

    private static String canonicalizeOrTrimIp(String clientIp) {
        String normalized = ClientIpResolver.normalizeIpLiteral(clientIp);
        return (normalized != null) ? normalized : clientIp.trim();
    }

    public long storeExpiredEvictions() {
        return quarantineRegistry.expiredEvictions()
                + revokedSessionStore.expiredEvictions()
                + preAuthBurstCounter.expiredEvictions()
                + suspiciousErrorCounter.expiredEvictions()
                + tokenBucketStore.expiredEvictions()
                + distinctResourceTracker.expiredEvictions()
                + actorHashIndex.expiredEvictions();
    }

    public long storeCapacitySheds() {
        return quarantineRegistry.capacityShedEvictions()
                + revokedSessionStore.capacityShedEvictions()
                + preAuthBurstCounter.capacityShedEvictions()
                + suspiciousErrorCounter.capacityShedEvictions()
                + tokenBucketStore.capacityShedEvictions()
                + distinctResourceTracker.capacityShedEvictions()
                + actorHashIndex.capacityShedEvictions();
    }

    /**
     * Returns low-cardinality internal engine store health metrics (zero PII, zero dynamic labels).
     */
    public EngineHealthMetrics healthMetrics() {
        long expired = storeExpiredEvictions();
        long sheds = storeCapacitySheds();
        return new EngineHealthMetrics(expired + sheds, expired, sheds, 0L, 0L, 0L, 0L);
    }

    /**
     * Adopts a deterministic Zero-PII fleet privacy seed derived from the Control Plane HMAC secret
     * when no explicit {@code privacySaltSeed} was configured.
     */
    public boolean adoptFleetPrivacySeedIfUnconfigured(String derivedSeed) {
        return ipHasher.adoptFleetSeedIfUnconfigured(derivedSeed);
    }

    /**
     * Registers an out-of-band non-blocking callback triggered when a new security event is emitted
     * so Control Plane heartbeats can micro-flush within {@code ~1s}.
     */
    public void onAnomalySignal(Runnable listener) {
        this.anomalySignalListener = listener;
    }

    /**
     * Returns {@code true} if the path is hard-protected from Sentinel dynamic route throttling
     * (root, health probes, Actuator, static bundles, webhooks, and Control Plane sync endpoints).
     */
    public static boolean isProtectedFromRouteThrottle(String rawPath) {
        if (rawPath == null || rawPath.isBlank()) {
            return true;
        }
        int q = rawPath.indexOf('?');
        String clean = ((q >= 0) ? rawPath.substring(0, q) : rawPath).trim().toLowerCase(Locale.ROOT);
        return clean.isEmpty()
                || "/".equals(clean)
                || "/health".equals(clean)
                || clean.startsWith("/health/")
                || "/livez".equals(clean)
                || "/readyz".equals(clean)
                || clean.startsWith("/actuator")
                || clean.startsWith("/_next")
                || clean.startsWith("/static/")
                || "/favicon.ico".equals(clean)
                || clean.contains("/webhooks/")
                || clean.startsWith("/api/v1/sync")
                || clean.startsWith("/api/sync/");
    }

    /**
     * Reconciles active Sentinel surgical Zero-PII actor-hash quarantines and temporary route throttles
     * pushed from OpenShield Cloud, immediately releasing any entries removed via 1-Click Rollback.
     */
    public void syncSentinelDirectives(
            List<RemoteFleetPolicy.ActorHashQuarantineDirective> actorDirectives,
            List<RemoteFleetPolicy.TemporaryRouteRuleDirective> routeDirectives
    ) {
        long nowMillis = clock.millis();
        if (actorDirectives != null) {
            Map<String, RemoteActorQuarantine> nextActors = new LinkedHashMap<>();
            for (RemoteFleetPolicy.ActorHashQuarantineDirective d : actorDirectives) {
                if (d == null || d.actorHash() == null || d.actorHash().isBlank() || nextActors.size() >= 256) {
                    continue;
                }
                String hash = d.actorHash().trim().toLowerCase(Locale.ROOT);
                long banSec = Math.max(60L, Math.min(86_400L, d.banSeconds()));
                long expMillis = (d.expiresAtEpochSeconds() != null && d.expiresAtEpochSeconds() > 0L)
                        ? d.expiresAtEpochSeconds() * 1000L
                        : nowMillis + (banSec * 1000L);
                if (expMillis > nowMillis) {
                    String reason = (d.reason() != null && !d.reason().isBlank())
                            ? d.reason().trim()
                            : "sentinel-actor-quarantine";
                    nextActors.put(hash, new RemoteActorQuarantine(hash, expMillis, banSec, reason));
                }
            }
            this.remoteActorQuarantines = Map.copyOf(nextActors);
        }

        if (routeDirectives != null) {
            List<ActiveTemporaryRouteRule> nextRules = new ArrayList<>();
            for (RemoteFleetPolicy.TemporaryRouteRuleDirective d : routeDirectives) {
                if (d == null || d.pathPrefix() == null || nextRules.size() >= 32) {
                    continue;
                }
                String prefix = d.pathPrefix().trim();
                if (!prefix.startsWith("/") || isProtectedFromRouteThrottle(prefix)) {
                    continue;
                }
                int maxReq = Math.max(2, d.maxRequests());
                int winSec = Math.max(10, Math.min(3_600, d.windowSeconds()));
                long expMillis = (d.expiresAtEpochSeconds() != null && d.expiresAtEpochSeconds() > 0L)
                        ? d.expiresAtEpochSeconds() * 1000L
                        : nowMillis + 1_800_000L;
                if (expMillis > nowMillis) {
                    String id = (d.id() != null && !d.id().isBlank()) ? d.id().trim() : "srr_" + (nextRules.size() + 1);
                    String method = (d.method() != null && !d.method().isBlank())
                            ? d.method().trim().toUpperCase(Locale.ROOT)
                            : "*";
                    String reason = (d.reason() != null && !d.reason().isBlank())
                            ? d.reason().trim()
                            : "sentinel-route-throttle";
                    nextRules.add(new ActiveTemporaryRouteRule(
                            id,
                            method,
                            prefix.toLowerCase(Locale.ROOT),
                            maxReq,
                            winSec,
                            expMillis,
                            reason
                    ));
                }
            }
            this.remoteTemporaryRouteRules = List.copyOf(nextRules);
        }
    }

    public Map<String, RemoteActorQuarantine> activeSentinelActorQuarantines() {
        return remoteActorQuarantines;
    }

    public List<ActiveTemporaryRouteRule> activeSentinelRouteRules() {
        return remoteTemporaryRouteRules;
    }

    public void manualQuarantineIp(String clientIp, long banSeconds, String reasonLabel) {
        if (clientIp == null || clientIp.isBlank()) {
            return;
        }
        String trimmed = clientIp.trim();
        allowlistedIps.remove(trimmed);
        long effectiveBan = Math.max(60L, banSeconds);
        String rule = (reasonLabel == null || reasonLabel.isBlank())
                ? "control-plane-manual-ban"
                : "manual-ban:" + reasonLabel.trim();
        long nowMillis = clock.millis();
        quarantineRegistry.quarantine(
                ipActorKey(trimmed),
                BlockReason.QUARANTINED,
                effectiveBan,
                Math.max(effectiveBan, config.autoQuarantineMaxBanSeconds()),
                rule,
                nowMillis
        );
        emitEvent(
                SecurityEventType.ENUMERATION_QUARANTINED,
                BlockReason.QUARANTINED,
                ShieldRequestContext.anonymous("MANUAL_BAN", "/control-plane/block", trimmed),
                1,
                effectiveBan,
                rule,
                nowMillis
        );
    }

    public ShieldMetricsSnapshot snapshot() {
        return metricsRecorder.snapshot(config.enabled(), runtimeMode, Instant.now(clock));
    }

    public ShieldDecision evaluateRequest(ShieldRequestContext context) {
        ShieldDecision pre = evaluatePreAuth(context, false);
        if (!pre.allowed() || context == null || !config.enabled() || "OPTIONS".equals(context.method())) {
            return pre;
        }
        if (context.actorTier() != ActorTier.TRUSTED
                && !isAllowlistedIp(context.clientIp())
                && !honeypotMatcher.isSafeExcludedPath(context.rawPath())) {
            String actorBaseKey = (context.authenticatedActorId() != null)
                    ? userActorKey(context.authenticatedActorId())
                    : ipActorKey(context.clientIp());
            ShieldDecision routeDecision = evaluateSentinelRouteRules(context, actorBaseKey, clock.millis());
            if (routeDecision != null) {
                return routeDecision;
            }
        }
        return pre;
    }

    /**
     * Stage 1 (Pre-Auth): drops revoked session tokens, Honeypots, Path Traversal, Pre-Auth bursts,
     * and unauthenticated quarantined IPs in sub-millisecond time.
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
        boolean ipAllowlisted = isAllowlistedIp(context.clientIp());
        ShieldMode activeMode = runtimeMode;

        // 0. Check if this specific Bearer/session token was revoked due to compromise!
        //    Even if the caller has ROLE_DOCTOR, a revoked stolen token is IMMEDIATELY rejected (HTTP 401),
        //    whereas a fresh re-login produces a new sessionFingerprint and works immediately!
        if (context.sessionFingerprint() != null) {
            RevokedSessionStore.RevokedSession revoked =
                    revokedSessionStore.findIfRevoked(context.sessionFingerprint(), nowMillis);
            if (revoked != null) {
                ShieldDecision decision = ShieldDecision.violation(
                        activeMode,
                        BlockReason.SESSION_REVOKED,
                        401,
                        revoked.remainingSeconds(nowMillis),
                        1,
                        revoked.matchedRule()
                );
                metricsRecorder.recordViolation(BlockReason.SESSION_REVOKED, !decision.allowed());
                return decision;
            }
        }

        // 1. Check active IP/user quarantine unless deferred to Post-Auth for Bearer token role inspection.
        if (!ipAllowlisted && !deferIpQuarantineToPostAuth && context.actorTier() != ActorTier.TRUSTED) {
            QuarantineRegistry.QuarantineEntry activeBan = quarantineRegistry.findActive(ipKey, nowMillis);
            if (activeBan == null && context.authenticatedActorId() != null) {
                activeBan = quarantineRegistry.findActive(userActorKey(context.authenticatedActorId()), nowMillis);
            }
            if (activeBan != null) {
                ShieldDecision decision = ShieldDecision.violation(
                        activeMode,
                        BlockReason.QUARANTINED,
                        403,
                        activeBan.remainingSeconds(nowMillis),
                        activeBan.strikeCount(),
                        activeBan.matchedRule()
                );
                metricsRecorder.recordViolation(BlockReason.QUARANTINED, !decision.allowed());
                return decision;
            }
            RemoteActorQuarantine sentinelBan = findRemoteActorQuarantine(
                    context.clientIp(),
                    context.authenticatedActorId(),
                    nowMillis
            );
            if (sentinelBan != null) {
                ShieldDecision decision = ShieldDecision.violation(
                        activeMode,
                        BlockReason.QUARANTINED,
                        403,
                        sentinelBan.remainingSeconds(nowMillis),
                        1,
                        "sentinel:" + sentinelBan.reason()
                );
                metricsRecorder.recordViolation(BlockReason.QUARANTINED, !decision.allowed());
                return decision;
            }
        }

        // 2. Inspect path traversal and honeypot traps.
        //    CRITICAL: If a Honeypot/Traversal request carries a session token (even a Doctor's token!),
        //    no legitimate UI button ever calls /.env -> that specific session token is COMPROMISED and revoked!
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
            if (context.sessionFingerprint() != null) {
                revokeCompromisedSession(context, trap.reason(), 0, trap.matchedRule(), nowMillis);
            }
            SecurityEventType eventType = (trap.reason() == BlockReason.PATH_TRAVERSAL)
                    ? SecurityEventType.PATH_TRAVERSAL_DETECTED
                    : SecurityEventType.HONEYPOT_TRIGGERED;
            ShieldDecision decision = ShieldDecision.violation(
                    activeMode,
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

        // 3. Pre-Auth Sliding-Window Burst Guard (tightened 4x during Under-Attack Lockdown)
        if (!ipAllowlisted && config.preAuthBurstEnabled() && context.actorTier() != ActorTier.TRUSTED) {
            int effectiveBurstMax = underAttackLockdown
                    ? Math.max(10, config.preAuthBurstMaxRequests() / 4)
                    : config.preAuthBurstMaxRequests();
            SlidingWindowCounter.AcquireResult burst = preAuthBurstCounter.tryAcquire(
                    ipKey,
                    effectiveBurstMax,
                    1,
                    nowMillis
            );
            if (!burst.allowed()) {
                String rule = "pre-auth-burst:" + effectiveBurstMax + "/" + config.preAuthBurstWindowSeconds() + "s";
                ShieldDecision decision = ShieldDecision.violation(
                        activeMode,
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

    public QuotaDecision evaluatePostAuthQuota(ShieldRequestContext context) {
        return evaluatePostAuthQuota(context, null, 0, null);
    }

    public QuotaDecision evaluatePostAuthQuota(
            ShieldRequestContext context,
            String explicitBucketName,
            int explicitCostOverride
    ) {
        return evaluatePostAuthQuota(context, explicitBucketName, explicitCostOverride, null);
    }

    /**
     * Stage 2 (Post-Auth): verifies session revocation, enforces shared-Wi-Fi-safe quarantines,
     * checks Distinct-Resource Anti-Exfiltration (DLP), and evaluates Cost-Weighted Token Buckets.
     */
    public QuotaDecision evaluatePostAuthQuota(
            ShieldRequestContext context,
            String explicitBucketName,
            int explicitCostOverride,
            String explicitProtectedResourceKey
    ) {
        if (!config.enabled() || context == null || "OPTIONS".equals(context.method())) {
            return new QuotaDecision(ShieldDecision.allow(), 0, 0);
        }

        long nowMillis = clock.millis();
        ActorTier tier = context.actorTier();
        String ipKey = ipActorKey(context.clientIp());

        // 0. Always check if this specific sessionFingerprint was revoked (applies to TRUSTED doctors too!)
        if (context.sessionFingerprint() != null) {
            RevokedSessionStore.RevokedSession revoked =
                    revokedSessionStore.findIfRevoked(context.sessionFingerprint(), nowMillis);
            if (revoked != null) {
                ShieldDecision decision = ShieldDecision.violation(
                        runtimeMode,
                        BlockReason.SESSION_REVOKED,
                        401,
                        revoked.remainingSeconds(nowMillis),
                        1,
                        revoked.matchedRule()
                );
                metricsRecorder.recordViolation(BlockReason.SESSION_REVOKED, !decision.allowed());
                return new QuotaDecision(decision, 0, 0);
            }
        }

        // 1. Non-trusted callers respect IP & user quarantines; verified TRUSTED doctors on shared
        //    hospital/clinic Wi-Fi bypass a guest's IP quarantine!
        if (tier != ActorTier.TRUSTED && !isAllowlistedIp(context.clientIp())) {
            QuarantineRegistry.QuarantineEntry activeBan = quarantineRegistry.findActive(ipKey, nowMillis);
            if (activeBan == null && context.authenticatedActorId() != null) {
                activeBan = quarantineRegistry.findActive(userActorKey(context.authenticatedActorId()), nowMillis);
            }
            if (activeBan != null) {
                ShieldDecision decision = ShieldDecision.violation(
                        runtimeMode,
                        BlockReason.QUARANTINED,
                        403,
                        activeBan.remainingSeconds(nowMillis),
                        activeBan.strikeCount(),
                        activeBan.matchedRule()
                );
                metricsRecorder.recordViolation(BlockReason.QUARANTINED, !decision.allowed());
                return new QuotaDecision(decision, 0, 0);
            }
            RemoteActorQuarantine sentinelBan = findRemoteActorQuarantine(
                    context.clientIp(),
                    context.authenticatedActorId(),
                    nowMillis
            );
            if (sentinelBan != null) {
                ShieldDecision decision = ShieldDecision.violation(
                        runtimeMode,
                        BlockReason.QUARANTINED,
                        403,
                        sentinelBan.remainingSeconds(nowMillis),
                        1,
                        "sentinel:" + sentinelBan.reason()
                );
                metricsRecorder.recordViolation(BlockReason.QUARANTINED, !decision.allowed());
                return new QuotaDecision(decision, 0, 0);
            }
        }

        if (honeypotMatcher.isSafeExcludedPath(context.rawPath())) {
            return new QuotaDecision(ShieldDecision.allow(), 0, 0);
        }

        String actorBaseKey = (context.authenticatedActorId() != null)
                ? userActorKey(context.authenticatedActorId())
                : ipKey;

        if (tier != ActorTier.TRUSTED && !isAllowlistedIp(context.clientIp())) {
            ShieldDecision sentinelRouteDecision = evaluateSentinelRouteRules(context, actorBaseKey, nowMillis);
            if (sentinelRouteDecision != null) {
                return new QuotaDecision(sentinelRouteDecision, 0, 0);
            }
        }

        // 2. Anti-Exfiltration DLP: count DISTINCT protected records (e.g. distinct patient charts)
        //    accessed per session/actor. Normal human work (many API calls on 3-8 charts) passes effortlessly;
        //    malware scraping > maxDistinctResources charts triggers immediate session revocation & user alert!
        if (config.exfiltrationEnabled()) {
            String resourceKey = (explicitProtectedResourceKey != null && !explicitProtectedResourceKey.isBlank())
                    ? explicitProtectedResourceKey.trim().toLowerCase(Locale.ROOT)
                    : extractProtectedResourceKey(context.rawPath());
            if (resourceKey != null) {
                String sessionOrActorKey = (context.sessionFingerprint() != null)
                        ? "dlp:sess:" + context.sessionFingerprint()
                        : "dlp:" + actorBaseKey;
                int distinctAccessed = distinctResourceTracker.recordAccessAndCountDistinct(
                        sessionOrActorKey,
                        resourceKey,
                        nowMillis
                );
                if (distinctAccessed > config.exfiltrationMaxDistinctResources()) {
                    distinctResourceTracker.reset(sessionOrActorKey);
                    String rule = "dlp-distinct-resources:" + distinctAccessed + "/" + config.exfiltrationWindowSeconds() + "s";
                    return handleSessionOrActorCompromise(
                            context,
                            BlockReason.EXFILTRATION_VELOCITY_EXCEEDED,
                            distinctAccessed,
                            rule,
                            nowMillis
                    );
                }
            }
        }

        if (!config.costQuotasEnabled()) {
            return new QuotaDecision(ShieldDecision.allow(), 0, 0);
        }

        // 3. Evaluate Cost-Weighted Token Buckets
        RouteQuotaRule matchedRoute = findMatchingRouteRule(context.method(), context.rawPath());
        int cost = (explicitCostOverride > 0)
                ? explicitCostOverride
                : (matchedRoute != null ? matchedRoute.cost() : 1);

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
                        runtimeMode,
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

        TierQuotaConfig tierQuota = config.quotaForTier(tier);
        String tierBucketKey = (tier == ActorTier.TRUSTED && context.sessionFingerprint() != null)
                ? "tier:TRUSTED:sess:" + context.sessionFingerprint()
                : "tier:" + tier.name() + ":" + actorBaseKey;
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

            if (tier == ActorTier.TRUSTED) {
                if (config.trustedQuotaBehavior() == TrustedQuotaBehavior.REVOKE_SESSION_AND_ALERT
                        && context.sessionFingerprint() != null) {
                    return handleSessionOrActorCompromise(
                            context,
                            BlockReason.COST_QUOTA_EXCEEDED,
                            0,
                            rule,
                            nowMillis
                    );
                }
                if (config.trustedQuotaBehavior() == TrustedQuotaBehavior.ALERT_ONLY) {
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
            }

            ShieldDecision violation = ShieldDecision.violation(
                    runtimeMode,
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
                    runtimeMode == ShieldMode.ENFORCE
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

    /**
     * Pardons an active quarantine using its GDPR-anonymized {@code act_<16hex>} hash directly
     * from the recent security events stream without ever exposing raw IPs to the browser.
     */
    public boolean pardonByActorHash(String actorHash) {
        if (actorHash == null || actorHash.isBlank()) {
            return false;
        }
        String trimmed = actorHash.trim().toLowerCase(Locale.ROOT);
        boolean pardonedRemote = false;
        Map<String, RemoteActorQuarantine> currentRemote = this.remoteActorQuarantines;
        if (currentRemote.containsKey(trimmed)) {
            Map<String, RemoteActorQuarantine> copy = new LinkedHashMap<>(currentRemote);
            copy.remove(trimmed);
            this.remoteActorQuarantines = Map.copyOf(copy);
            pardonedRemote = true;
        }
        List<String> keys = actorHashIndex.getIfPresent(trimmed, clock.millis());
        if (keys == null || keys.isEmpty()) {
            return pardonedRemote;
        }
        for (String key : keys) {
            quarantineRegistry.pardon(key);
            suspiciousErrorCounter.reset(key);
        }
        actorHashIndex.remove(trimmed);
        return true;
    }

    /**
     * Records a Module 3 (Form/Browser) or Module 4 (AI Prompt/Wallet) security violation into
     * OpenShield's unified metrics snapshot and event stream, respecting {@code OBSERVE} vs {@code ENFORCE}.
     */
    public ShieldDecision reportModuleViolation(
            ShieldRequestContext context,
            SecurityEventType eventType,
            BlockReason reason,
            int recommendedHttpStatus,
            long retryOrBanSeconds,
            boolean quarantineIp,
            String matchedRule
    ) {
        if (!config.enabled() || context == null) {
            return ShieldDecision.allow();
        }
        long nowMillis = clock.millis();
        int strike = 1;
        long effectiveSeconds = Math.max(1L, retryOrBanSeconds);
        if (quarantineIp && context.actorTier() != ActorTier.TRUSTED) {
            QuarantineRegistry.QuarantineEntry ban = quarantineRegistry.quarantine(
                    ipActorKey(context.clientIp()),
                    reason,
                    effectiveSeconds,
                    Math.max(effectiveSeconds, config.autoQuarantineMaxBanSeconds()),
                    matchedRule,
                    nowMillis
            );
            strike = ban.strikeCount();
            effectiveSeconds = ban.lastBanDurationSeconds();
        }
        ShieldDecision decision = ShieldDecision.violation(
                runtimeMode,
                reason,
                recommendedHttpStatus,
                effectiveSeconds,
                strike,
                matchedRule
        );
        metricsRecorder.recordViolation(reason, !decision.allowed());
        emitEvent(eventType, reason, context, strike, effectiveSeconds, matchedRule, nowMillis);
        return decision;
    }

    private QuotaDecision handleSessionOrActorCompromise(
            ShieldRequestContext context,
            BlockReason triggerReason,
            int distinctResourcesAccessed,
            String rule,
            long nowMillis
    ) {
        if (context.sessionFingerprint() != null) {
            revokeCompromisedSession(context, triggerReason, distinctResourcesAccessed, rule, nowMillis);
            ShieldDecision decision = ShieldDecision.violation(
                    runtimeMode,
                    BlockReason.SESSION_REVOKED,
                    401,
                    config.revokedSessionRetentionSeconds(),
                    1,
                    rule
            );
            metricsRecorder.recordViolation(triggerReason, !decision.allowed());
            emitEvent(
                    SecurityEventType.SESSION_COMPROMISED_REVOKED,
                    triggerReason,
                    context,
                    1,
                    config.revokedSessionRetentionSeconds(),
                    rule,
                    nowMillis
            );
            return new QuotaDecision(decision, 0, 0);
        }

        // Anonymous or tokenless scraping fallback -> standard quarantine
        String key = (context.authenticatedActorId() != null)
                ? userActorKey(context.authenticatedActorId())
                : ipActorKey(context.clientIp());
        QuarantineRegistry.QuarantineEntry ban = quarantineRegistry.quarantine(
                key,
                triggerReason,
                config.autoQuarantineBaseBanSeconds(),
                config.autoQuarantineMaxBanSeconds(),
                rule,
                nowMillis
        );
        ShieldDecision decision = ShieldDecision.violation(
                runtimeMode,
                triggerReason,
                403,
                ban.lastBanDurationSeconds(),
                ban.strikeCount(),
                rule
        );
        metricsRecorder.recordViolation(triggerReason, !decision.allowed());
        emitEvent(
                SecurityEventType.EXFILTRATION_DETECTED,
                triggerReason,
                context,
                ban.strikeCount(),
                ban.lastBanDurationSeconds(),
                rule,
                nowMillis
        );
        return new QuotaDecision(decision, 0, 0);
    }

    private void revokeCompromisedSession(
            ShieldRequestContext context,
            BlockReason triggerReason,
            int distinctResourcesAccessed,
            String rule,
            long nowMillis
    ) {
        boolean newlyRevoked = revokedSessionStore.revokeOnce(
                context.sessionFingerprint(),
                triggerReason,
                rule,
                nowMillis
        );
        if (!newlyRevoked) {
            return;
        }
        String rawIdentity = (context.authenticatedActorId() != null)
                ? context.clientIp() + "|" + context.authenticatedActorId()
                : context.clientIp();
        CompromisedSessionEvent alert = new CompromisedSessionEvent(
                Instant.ofEpochMilli(nowMillis),
                context.authenticatedActorId(),
                context.actorTier(),
                context.sessionFingerprint(),
                ipHasher.anonymize(rawIdentity),
                triggerReason,
                SecurityEvent.sanitizePathForTelemetry(context.rawPath()),
                distinctResourcesAccessed,
                rule,
                runtimeMode == ShieldMode.ENFORCE
        );
        try {
            compromisedSessionHandler.onSessionCompromised(alert);
        } catch (RuntimeException ignored) {
            // Notification handler failures must never crash the request thread.
        }
    }

    /**
     * Revokes a specific session fingerprint (e.g. after repeated BOLA/IDOR probes)
     * and dispatches a CompromisedSessionEvent alert.
     */
    public ShieldDecision revokeSessionOnViolation(
            ShieldRequestContext context,
            BlockReason triggerReason,
            int distinctCount,
            String matchedRule
    ) {
        long nowMillis = clock.millis();
        revokeCompromisedSession(context, triggerReason, distinctCount, matchedRule, nowMillis);
        ShieldDecision decision = ShieldDecision.violation(
                runtimeMode,
                BlockReason.SESSION_REVOKED,
                401,
                1L,
                distinctCount,
                matchedRule
        );
        metricsRecorder.recordViolation(BlockReason.SESSION_REVOKED, !decision.allowed());
        emitEvent(
                SecurityEventType.SESSION_COMPROMISED_REVOKED,
                BlockReason.SESSION_REVOKED,
                context,
                distinctCount,
                0L,
                matchedRule,
                nowMillis
        );
        return decision;
    }

    public String extractProtectedResourceKey(String rawPath) {
        if (config.resourceExtractionRules().isEmpty() || rawPath == null) {
            return null;
        }
        int qIdx = rawPath.indexOf('?');
        String cleanPath = (qIdx >= 0) ? rawPath.substring(0, qIdx) : rawPath;
        for (ResourceExtractionRule rule : config.resourceExtractionRules()) {
            String key = rule.extractResourceKey(cleanPath);
            if (key != null) {
                return key;
            }
        }
        return null;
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

    private RemoteActorQuarantine findRemoteActorQuarantine(
            String clientIp,
            String authenticatedActorId,
            long nowMillis
    ) {
        Map<String, RemoteActorQuarantine> snapshot = this.remoteActorQuarantines;
        if (snapshot.isEmpty() || clientIp == null || clientIp.isBlank()) {
            return null;
        }
        RemoteActorQuarantine match = lookupActiveRemoteBan(snapshot, ipHasher.anonymize(clientIp), nowMillis);
        if (match != null) {
            return match;
        }
        match = lookupActiveRemoteBan(snapshot, ipHasher.anonymizeForPreviousUtcDay(clientIp), nowMillis);
        if (match != null) {
            return match;
        }
        if (authenticatedActorId != null && !authenticatedActorId.isBlank()) {
            String composite = clientIp + "|" + authenticatedActorId;
            match = lookupActiveRemoteBan(snapshot, ipHasher.anonymize(composite), nowMillis);
            if (match != null) {
                return match;
            }
            return lookupActiveRemoteBan(snapshot, ipHasher.anonymizeForPreviousUtcDay(composite), nowMillis);
        }
        return null;
    }

    private static RemoteActorQuarantine lookupActiveRemoteBan(
            Map<String, RemoteActorQuarantine> snapshot,
            String actorHash,
            long nowMillis
    ) {
        RemoteActorQuarantine entry = snapshot.get(actorHash);
        return (entry != null && entry.expiresAtMillis() > nowMillis) ? entry : null;
    }

    private ShieldDecision evaluateSentinelRouteRules(
            ShieldRequestContext context,
            String actorBaseKey,
            long nowMillis
    ) {
        List<ActiveTemporaryRouteRule> rules = this.remoteTemporaryRouteRules;
        if (rules.isEmpty() || isProtectedFromRouteThrottle(context.rawPath())) {
            return null;
        }
        int qIdx = context.rawPath().indexOf('?');
        String cleanPath = ((qIdx >= 0) ? context.rawPath().substring(0, qIdx) : context.rawPath())
                .toLowerCase(Locale.ROOT);
        for (ActiveTemporaryRouteRule rule : rules) {
            if (rule.expiresAtMillis() <= nowMillis) {
                continue;
            }
            if (!"*".equals(rule.method()) && !rule.method().equals(context.method())) {
                continue;
            }
            if (!cleanPath.startsWith(rule.normalizedPathPrefix())) {
                continue;
            }
            double refillPerSec = (double) rule.maxRequests() / (double) rule.windowSeconds();
            TokenBucketStore.ConsumeResult res = tokenBucketStore.tryConsume(
                    "sentinel-route:" + rule.id() + ":" + actorBaseKey,
                    rule.maxRequests(),
                    refillPerSec,
                    1,
                    nowMillis
            );
            if (!res.allowed()) {
                String ruleLabel = "sentinel-route:" + rule.id() + "(" + rule.maxRequests() + "/" + rule.windowSeconds() + "s)";
                ShieldDecision violation = ShieldDecision.violation(
                        runtimeMode,
                        BlockReason.SENTINEL_ROUTE_THROTTLE,
                        429,
                        res.retryAfterSeconds(),
                        1,
                        ruleLabel
                );
                metricsRecorder.recordViolation(BlockReason.SENTINEL_ROUTE_THROTTLE, !violation.allowed());
                emitEvent(
                        SecurityEventType.SENTINEL_ROUTE_THROTTLED,
                        BlockReason.SENTINEL_ROUTE_THROTTLE,
                        context,
                        1,
                        res.retryAfterSeconds(),
                        ruleLabel,
                        nowMillis
                );
                return violation;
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
        String actorHash = ipHasher.anonymize(rawIdentity);
        List<String> associatedKeys = (context.authenticatedActorId() != null)
                ? List.of(ipActorKey(context.clientIp()), userActorKey(context.authenticatedActorId()))
                : List.of(ipActorKey(context.clientIp()));
        actorHashIndex.compute(
                actorHash,
                nowMillis,
                (k, old) -> new BoundedTtlStore.ExpiringValue<>(associatedKeys, nowMillis + 86_400_000L)
        );

        SecurityEvent event = new SecurityEvent(
                Instant.ofEpochMilli(nowMillis),
                type,
                reason,
                (reason != BlockReason.TRUSTED_ANOMALY_OBSERVED) && (runtimeMode == ShieldMode.ENFORCE),
                actorHash,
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
        Runnable signal = this.anomalySignalListener;
        if (signal != null && type != SecurityEventType.QUARANTINED_REQUEST_DROPPED) {
            try {
                signal.run();
            } catch (RuntimeException ignored) {
                // Fast-flush notification must never disrupt request threads.
            }
        }
    }
}
