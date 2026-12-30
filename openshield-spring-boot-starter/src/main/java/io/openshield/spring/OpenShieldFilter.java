package io.openshield.spring;

import io.openshield.core.ShieldDecision;
import io.openshield.core.ShieldEngine;
import io.openshield.core.ShieldRequestContext;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;

/**
 * Stage 1 (Pre-Auth) Servlet filter running ahead of Spring Security.
 * <p>
 * Drops Honeypot scanners, Path Traversal payloads, Pre-Auth bursts, and unauthenticated
 * quarantined IPs in sub-millisecond time. When a request carries a bounded {@code Bearer}
 * token, IP quarantine evaluation is deferred to {@link OpenShieldQuotaInterceptor} so
 * verified {@code TRUSTED} professionals (e.g., doctors on shared clinic/hospital Wi-Fi)
 * are never locked out by a guest's IP ban.
 */
public class OpenShieldFilter extends OncePerRequestFilter {

    public static final String HEADER_RETRY_AFTER = ProblemResponseWriter.HEADER_RETRY_AFTER;
    public static final String HEADER_SHIELD_OBSERVED = ProblemResponseWriter.HEADER_SHIELD_OBSERVED;
    static final String ATTR_VERIFIED_CONTEXT = "openshield.verified_context";
    static final String ATTR_CLIENT_IP = "openshield.client_ip";
    static final String ATTR_RAW_PATH = "openshield.raw_path";

    private static final int MAX_BEARER_HEADER_LENGTH = 8192;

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
        request.setAttribute(ATTR_CLIENT_IP, clientIp);
        request.setAttribute(ATTR_RAW_PATH, rawPath);

        boolean hasCandidateBearerToken = hasBoundedBearerHeader(request);
        ShieldRequestContext preContext = ShieldRequestContext.anonymous(
                request.getMethod(),
                rawPath,
                clientIp
        );

        ShieldDecision decision = engine.evaluatePreAuth(preContext, hasCandidateBearerToken);
        if (!decision.allowed()) {
            ProblemResponseWriter.writeBlocked(response, decision);
            return;
        }

        if (decision.wouldBlockInEnforce()) {
            response.setHeader(HEADER_SHIELD_OBSERVED, decision.reason().name());
        }

        filterChain.doFilter(request, response);

        Object verifiedAttr = request.getAttribute(ATTR_VERIFIED_CONTEXT);
        ShieldRequestContext postContext = (verifiedAttr instanceof ShieldRequestContext verified)
                ? verified
                : preContext;

        engine.recordResponseStatus(postContext, response.getStatus());
    }

    private static boolean hasBoundedBearerHeader(HttpServletRequest request) {
        String auth = request.getHeader("Authorization");
        if (auth == null || auth.length() < 16 || auth.length() > MAX_BEARER_HEADER_LENGTH) {
            return false;
        }
        return auth.regionMatches(true, 0, "Bearer ", 0, 7);
    }

    static String extractRawPath(HttpServletRequest request) {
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
}
