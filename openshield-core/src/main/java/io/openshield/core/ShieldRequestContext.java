package io.openshield.core;

/**
 * Normalized, framework-agnostic snapshot of an incoming HTTP request.
 *
 * @param method               HTTP method (e.g. GET, POST)
 * @param rawPath              Raw URI path before servlet normalization
 * @param clientIp             Resolved client IP address
 * @param authenticatedActorId Optional authenticated user/subject ID (null when anonymous or pre-auth)
 * @param actorTier            Cryptographically verified privilege tier ({@link ActorTier#ANONYMOUS} before auth)
 * @param sessionFingerprint   Optional SHA-256 fingerprint of the caller's Bearer JWT or session cookie
 */
public record ShieldRequestContext(
        String method,
        String rawPath,
        String clientIp,
        String authenticatedActorId,
        ActorTier actorTier,
        String sessionFingerprint
) {
    public ShieldRequestContext {
        method = (method == null || method.isBlank()) ? "UNKNOWN" : method.trim().toUpperCase();
        rawPath = (rawPath == null || rawPath.isBlank()) ? "/" : rawPath.trim();
        clientIp = (clientIp == null || clientIp.isBlank()) ? "unknown" : clientIp.trim();
        authenticatedActorId = (authenticatedActorId == null || authenticatedActorId.isBlank())
                ? null
                : authenticatedActorId.trim();
        if (actorTier == null) {
            actorTier = (authenticatedActorId != null) ? ActorTier.STANDARD : ActorTier.ANONYMOUS;
        }
        sessionFingerprint = (sessionFingerprint == null || sessionFingerprint.isBlank())
                ? null
                : sessionFingerprint.trim();
    }

    public ShieldRequestContext(
            String method,
            String rawPath,
            String clientIp,
            String authenticatedActorId,
            ActorTier actorTier
    ) {
        this(method, rawPath, clientIp, authenticatedActorId, actorTier, null);
    }

    public ShieldRequestContext(String method, String rawPath, String clientIp, String authenticatedActorId) {
        this(
                method,
                rawPath,
                clientIp,
                authenticatedActorId,
                authenticatedActorId != null ? ActorTier.STANDARD : ActorTier.ANONYMOUS,
                null
        );
    }

    public static ShieldRequestContext anonymous(String method, String rawPath, String clientIp) {
        return new ShieldRequestContext(method, rawPath, clientIp, null, ActorTier.ANONYMOUS, null);
    }

    public static ShieldRequestContext trusted(String method, String rawPath, String clientIp, String actorId) {
        return new ShieldRequestContext(method, rawPath, clientIp, actorId, ActorTier.TRUSTED, null);
    }

    public static ShieldRequestContext trustedSession(
            String method,
            String rawPath,
            String clientIp,
            String actorId,
            String sessionFingerprint
    ) {
        return new ShieldRequestContext(method, rawPath, clientIp, actorId, ActorTier.TRUSTED, sessionFingerprint);
    }
}
