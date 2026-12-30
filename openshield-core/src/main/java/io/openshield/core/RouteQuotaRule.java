package io.openshield.core;

import java.util.Locale;

/**
 * Cost-weighted quota rule for a specific HTTP route or endpoint group.
 *
 * @param name                     Rule identifier for logs and metrics (e.g. "booking-create", "ai-agent")
 * @param httpMethod               Optional HTTP method filter ("POST", "GET", or "*" / null for any method)
 * @param pathPrefix               Normalized lowercase path prefix (e.g. "/api/v1/booking/")
 * @param cost                     Tokens deducted per request from the caller's tier bucket
 * @param dedicatedBucket          Optional isolated Token Bucket just for this route (e.g. strict public lead form cap)
 */
public record RouteQuotaRule(
        String name,
        String httpMethod,
        String pathPrefix,
        int cost,
        TierQuotaConfig dedicatedBucket
) {
    public RouteQuotaRule {
        name = (name == null || name.isBlank()) ? "route-rule" : name.trim();
        httpMethod = (httpMethod == null || httpMethod.isBlank() || "*".equals(httpMethod.trim()))
                ? null
                : httpMethod.trim().toUpperCase(Locale.ROOT);
        pathPrefix = (pathPrefix == null || pathPrefix.isBlank())
                ? "/"
                : (pathPrefix.trim().startsWith("/") ? pathPrefix.trim() : "/" + pathPrefix.trim())
                        .toLowerCase(Locale.ROOT);
        cost = Math.max(1, cost);
    }

    public static RouteQuotaRule weighted(String name, String httpMethod, String pathPrefix, int cost) {
        return new RouteQuotaRule(name, httpMethod, pathPrefix, cost, null);
    }

    public static RouteQuotaRule isolated(
            String name,
            String httpMethod,
            String pathPrefix,
            int cost,
            int capacity,
            double refillPerSecond
    ) {
        return new RouteQuotaRule(
                name,
                httpMethod,
                pathPrefix,
                cost,
                new TierQuotaConfig(capacity, refillPerSecond)
        );
    }

    public boolean matches(String requestMethod, String normalizedLowerPath) {
        if (httpMethod != null && !httpMethod.equalsIgnoreCase(requestMethod)) {
            return false;
        }
        return normalizedLowerPath.startsWith(pathPrefix);
    }
}
