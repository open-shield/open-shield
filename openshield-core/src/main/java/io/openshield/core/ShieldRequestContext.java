package io.openshield.core;

/**
 * Normalized, framework-agnostic snapshot of an incoming HTTP request.
 *
 * @param method               HTTP method (e.g. GET, POST)
 * @param rawPath              Raw URI path before servlet normalization (critical to catch traversal tricks)
 * @param clientIp             Resolved client IP address
 * @param authenticatedActorId Optional authenticated user/subject ID (null when anonymous or pre-auth)
 */
public record ShieldRequestContext(
        String method,
        String rawPath,
        String clientIp,
        String authenticatedActorId
) {
    public ShieldRequestContext {
        method = (method == null || method.isBlank()) ? "UNKNOWN" : method.trim().toUpperCase();
        rawPath = (rawPath == null || rawPath.isBlank()) ? "/" : rawPath.trim();
        clientIp = (clientIp == null || clientIp.isBlank()) ? "unknown" : clientIp.trim();
        authenticatedActorId = (authenticatedActorId == null || authenticatedActorId.isBlank())
                ? null
                : authenticatedActorId.trim();
    }

    public static ShieldRequestContext anonymous(String method, String rawPath, String clientIp) {
        return new ShieldRequestContext(method, rawPath, clientIp, null);
    }
}
