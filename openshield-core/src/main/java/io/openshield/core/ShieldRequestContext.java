package io.openshield.core;

/**
 * Normalized, framework-agnostic snapshot of an incoming HTTP request.
 *
 * @param method               HTTP method (e.g. GET, POST)
 * @param rawPath              Raw URI path before servlet normalization
 * @param clientIp             Resolved client IP address
 * @param authenticatedActorId Optional authenticated user/subject ID (null when anonymous or pre-auth)
 * @param actorTier            Cryptographically verified privilege tier ({@link ActorTier#ANONYMOUS} before auth)
 */
public record ShieldRequestContext(
        String method,
        String rawPath,
        String clientIp,
        String authenticatedActorId,
        ActorTier actorTier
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
    }

    public ShieldRequestContext(String method, String rawPath, String clientIp, String authenticatedActorId) {
        this(
                method,
                rawPath,
                clientIp,
                authenticatedActorId,
                authenticatedActorId != null ? ActorTier.STANDARD : ActorTier.ANONYMOUS
        );
    }

    public static ShieldRequestContext anonymous(String method, String rawPath, String clientIp) {
        return new ShieldRequestContext(method, rawPath, clientIp, null, ActorTier.ANONYMOUS);
    }

    public static ShieldRequestContext trusted(String method, String rawPath, String clientIp, String actorId) {
        return new ShieldRequestContext(method, rawPath, clientIp, actorId, ActorTier.TRUSTED);
    }
}
