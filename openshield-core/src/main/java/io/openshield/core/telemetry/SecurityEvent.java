package io.openshield.core.telemetry;

import io.openshield.core.BlockReason;

import java.time.Instant;

/**
 * Sanitized, privacy-safe security telemetry event.
 * Never carries raw IP addresses, query strings, headers, cookies, or request bodies.
 */
public record SecurityEvent(
        Instant timestamp,
        SecurityEventType type,
        BlockReason reason,
        boolean enforced,
        String actorHash,
        String method,
        String sanitizedPath,
        int strikeCount,
        long banDurationSeconds,
        String matchedRule
) {
    private static final int MAX_LOGGED_PATH_LENGTH = 120;

    public static String sanitizePathForTelemetry(String rawPath) {
        if (rawPath == null || rawPath.isBlank()) {
            return "/";
        }
        int queryIdx = rawPath.indexOf('?');
        String withoutQuery = (queryIdx >= 0) ? rawPath.substring(0, queryIdx) : rawPath;
        int fragmentIdx = withoutQuery.indexOf('#');
        String clean = (fragmentIdx >= 0) ? withoutQuery.substring(0, fragmentIdx) : withoutQuery;
        // Strip control characters to prevent log-injection attacks (CRLF injection).
        String singleLine = clean.replaceAll("[\\r\\n\\t\\p{Cntrl}]", "_");
        if (singleLine.length() > MAX_LOGGED_PATH_LENGTH) {
            return singleLine.substring(0, MAX_LOGGED_PATH_LENGTH) + "...";
        }
        return singleLine;
    }
}
