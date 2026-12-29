package io.openshield.core;

/**
 * Immutable decision returned by {@link ShieldEngine#evaluateRequest(ShieldRequestContext)} in sub-millisecond time.
 *
 * @param allowed             True if the request may proceed to the application
 * @param wouldBlockInEnforce True when a security rule matched (even if {@link ShieldMode#OBSERVE} let it pass)
 * @param reason              Reason for flagging/blocking, or {@link BlockReason#NONE}
 * @param httpStatus          Recommended HTTP response status when blocked (403 or 429; 200 when allowed)
 * @param retryAfterSeconds   Seconds until throttle/quarantine resets (0 when allowed)
 * @param strikeCount         Progressive strike count for the offending actor
 * @param matchedRule         Diagnostic rule identifier (safe for internal telemetry, never exposed to attackers)
 */
public record ShieldDecision(
        boolean allowed,
        boolean wouldBlockInEnforce,
        BlockReason reason,
        int httpStatus,
        long retryAfterSeconds,
        int strikeCount,
        String matchedRule
) {
    private static final ShieldDecision ALLOW = new ShieldDecision(
            true, false, BlockReason.NONE, 200, 0L, 0, null);

    public static ShieldDecision allow() {
        return ALLOW;
    }

    public static ShieldDecision violation(
            ShieldMode mode,
            BlockReason reason,
            int httpStatus,
            long retryAfterSeconds,
            int strikeCount,
            String matchedRule
    ) {
        boolean enforce = (mode == ShieldMode.ENFORCE);
        return new ShieldDecision(
                !enforce,
                true,
                reason,
                httpStatus,
                Math.max(1L, retryAfterSeconds),
                Math.max(1, strikeCount),
                matchedRule
        );
    }
}
