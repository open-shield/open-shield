package io.openshield.spring;

import io.openshield.core.BlockReason;
import io.openshield.core.ShieldDecision;
import io.openshield.core.ShieldEngine;
import io.openshield.core.ShieldRequestContext;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.Principal;

/**
 * High-precedence Servlet filter executing OpenShield's pre-auth gate and post-response
 * enumeration detector.
 * <p>
 * Serializes RFC-7807 {@code application/problem+json} directly without binding to Jackson 2 vs Jackson 3,
 * ensuring binary compatibility across both Spring Boot 3.x and Spring Boot 4.x applications.
 */
public class OpenShieldFilter extends OncePerRequestFilter {

    public static final String HEADER_RETRY_AFTER = "Retry-After";
    public static final String HEADER_SHIELD_OBSERVED = "X-OpenShield-Observed";
    private static final String PROBLEM_JSON_CONTENT_TYPE = "application/problem+json;charset=UTF-8";

    private final ShieldEngine engine;
    private final TrustedClientIpResolver ipResolver;

    public OpenShieldFilter(ShieldEngine engine, TrustedClientIpResolver ipResolver) {
        this.engine = engine;
        this.ipResolver = ipResolver;
    }

    @Override
    protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain filterChain
    ) throws ServletException, IOException {
        String rawPath = extractRawPath(request);
        String clientIp = ipResolver.resolve(request);
        Principal prePrincipal = request.getUserPrincipal();
        String actorId = (prePrincipal != null) ? prePrincipal.getName() : null;

        ShieldRequestContext preContext = new ShieldRequestContext(
                request.getMethod(),
                rawPath,
                clientIp,
                actorId
        );

        ShieldDecision decision = engine.evaluateRequest(preContext);
        if (!decision.allowed()) {
            writeBlockedProblemDetail(response, decision);
            return;
        }

        if (decision.wouldBlockInEnforce()) {
            // Observe mode: tag response subtly for QA / staging testing without blocking traffic.
            response.setHeader(HEADER_SHIELD_OBSERVED, decision.reason().name());
        }

        filterChain.doFilter(request, response);

        Principal postPrincipal = request.getUserPrincipal();
        String effectiveActorId = (postPrincipal != null) ? postPrincipal.getName() : actorId;
        ShieldRequestContext postContext = (effectiveActorId != null && !effectiveActorId.equals(actorId))
                ? new ShieldRequestContext(request.getMethod(), rawPath, clientIp, effectiveActorId)
                : preContext;

        engine.recordResponseStatus(postContext, response.getStatus());
    }

    private static String extractRawPath(HttpServletRequest request) {
        String uri = request.getRequestURI();
        if (uri != null && !uri.isBlank()) {
            String contextPath = request.getContextPath();
            if (contextPath != null && !contextPath.isEmpty() && uri.startsWith(contextPath)) {
                String stripped = uri.substring(contextPath.length());
                return stripped.isEmpty() ? "/" : stripped;
            }
            return uri;
        }
        String servletPath = request.getServletPath();
        return (servletPath == null || servletPath.isBlank()) ? "/" : servletPath;
    }

    private static void writeBlockedProblemDetail(
            HttpServletResponse response,
            ShieldDecision decision
    ) throws IOException {
        int status = decision.httpStatus();
        String title = (status == 429) ? "Too Many Requests" : "Forbidden";
        String detail = (decision.reason() == BlockReason.PRE_AUTH_BURST)
                ? "Request burst limit exceeded. Please retry shortly."
                : "Access temporarily restricted by security policy.";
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
