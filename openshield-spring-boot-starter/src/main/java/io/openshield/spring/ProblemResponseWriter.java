package io.openshield.spring;

import io.openshield.core.BlockReason;
import io.openshield.core.ShieldDecision;
import jakarta.servlet.http.HttpServletResponse;

import java.io.IOException;
import java.nio.charset.StandardCharsets;

final class ProblemResponseWriter {

    static final String HEADER_RETRY_AFTER = "Retry-After";
    static final String HEADER_SHIELD_OBSERVED = "X-OpenShield-Observed";
    static final String HEADER_RATELIMIT_LIMIT = "X-RateLimit-Limit";
    static final String HEADER_RATELIMIT_REMAINING = "X-RateLimit-Remaining";
    private static final String PROBLEM_JSON_CONTENT_TYPE = "application/problem+json;charset=UTF-8";

    private ProblemResponseWriter() {
    }

    static void writeBlocked(HttpServletResponse response, ShieldDecision decision) throws IOException {
        int status = decision.httpStatus();
        String title = (status == 429) ? "Too Many Requests" : "Forbidden";
        String detail;
        if (decision.reason() == BlockReason.COST_QUOTA_EXCEEDED) {
            detail = "Too many requests for this operation. Please wait before retrying.";
        } else if (decision.reason() == BlockReason.PRE_AUTH_BURST) {
            detail = "Request burst limit exceeded. Please retry shortly.";
        } else {
            detail = "Access temporarily restricted by security policy.";
        }
        String code = (status == 429) ? "TOO_MANY_REQUESTS" : "FORBIDDEN";

        response.setStatus(status);
        response.setContentType(PROBLEM_JSON_CONTENT_TYPE);
        response.setHeader("Cache-Control", "no-store");
        if (decision.retryAfterSeconds() > 0) {
            response.setHeader(HEADER_RETRY_AFTER, String.valueOf(decision.retryAfterSeconds()));
        }

        String json = "{"
                + "\"type\":\"about:blank\","
                + "\"title\":\"" + title + "\","
                + "\"status\":" + status + ","
                + "\"detail\":\"" + detail + "\","
                + "\"code\":\"" + code + "\","
                + "\"reason\":\"" + decision.reason().name() + "\","
                + "\"retryAfter\":" + decision.retryAfterSeconds()
                + "}";
        byte[] bytes = json.getBytes(StandardCharsets.UTF_8);
        response.setContentLength(bytes.length);
        response.getOutputStream().write(bytes);
    }
}
