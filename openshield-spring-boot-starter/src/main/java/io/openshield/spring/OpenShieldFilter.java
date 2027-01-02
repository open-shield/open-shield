package io.openshield.spring;

import io.openshield.core.ActorTier;
import io.openshield.core.BlockReason;
import io.openshield.core.ShieldDecision;
import io.openshield.core.ShieldEngine;
import io.openshield.core.ShieldRequestContext;
import io.openshield.core.form.BrowserSignalInspector;
import io.openshield.core.telemetry.SecurityEventType;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;

/**
 * Stage 1 (Pre-Auth) Servlet filter running ahead of Spring Security.
 */
public class OpenShieldFilter extends OncePerRequestFilter {

    public static final String HEADER_RETRY_AFTER = ProblemResponseWriter.HEADER_RETRY_AFTER;
    public static final String HEADER_SHIELD_OBSERVED = ProblemResponseWriter.HEADER_SHIELD_OBSERVED;
    static final String ATTR_VERIFIED_CONTEXT = "openshield.verified_context";
    static final String ATTR_CLIENT_IP = "openshield.client_ip";
    static final String ATTR_RAW_PATH = "openshield.raw_path";
    static final String ATTR_SESSION_FINGERPRINT = "openshield.session_fp";

    private final ShieldEngine engine;
    private final TrustedClientIpResolver ipResolver;
    private final BrowserSignalInspector browserInspector;
    private final boolean blockOffensiveScanners;
    private final boolean blockCrossSiteMutations;

    public OpenShieldFilter(ShieldEngine engine, TrustedClientIpResolver ipResolver) {
        this(engine, ipResolver, new BrowserSignalInspector(null, null), true, false);
    }

    public OpenShieldFilter(
            ShieldEngine engine,
            TrustedClientIpResolver ipResolver,
            BrowserSignalInspector browserInspector,
            boolean blockOffensiveScanners,
            boolean blockCrossSiteMutations
    ) {
        this.engine = engine;
        this.ipResolver = ipResolver;
        this.browserInspector = (browserInspector != null)
                ? browserInspector
                : new BrowserSignalInspector(null, null);
        this.blockOffensiveScanners = blockOffensiveScanners;
        this.blockCrossSiteMutations = blockCrossSiteMutations;
    }

    @Override
    protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain filterChain
    ) throws ServletException, IOException {
        String rawPath = extractRawPath(request);
        String clientIp = ipResolver.resolve(request);
        String sessionFp = SessionFingerprintExtractor.extractBearerFingerprint(request);

        request.setAttribute(ATTR_CLIENT_IP, clientIp);
        request.setAttribute(ATTR_RAW_PATH, rawPath);
        if (sessionFp != null) {
            request.setAttribute(ATTR_SESSION_FINGERPRINT, sessionFp);
        }

        ShieldRequestContext preContext = new ShieldRequestContext(
                request.getMethod(),
                rawPath,
                clientIp,
                null,
                ActorTier.ANONYMOUS,
                sessionFp
        );

        ShieldDecision decision = engine.evaluatePreAuth(preContext, sessionFp != null);
        if (!decision.allowed()) {
            ProblemResponseWriter.writeBlocked(response, decision);
            return;
        }

        // Module 3A: Offensive vulnerability scanner User-Agent trap (sqlmap, nikto, nuclei, zgrab...)
        if (blockOffensiveScanners
                && browserInspector.isOffensiveScannerUserAgent(request.getHeader("User-Agent"))) {
            ShieldDecision scannerDecision = engine.reportModuleViolation(
                    preContext,
                    SecurityEventType.OFFENSIVE_SCANNER_DETECTED,
                    BlockReason.OFFENSIVE_SCANNER_UA,
                    403,
                    engine.config().honeypotBanSeconds(),
                    true,
                    "offensive-scanner-ua"
            );
            if (!scannerDecision.allowed()) {
                ProblemResponseWriter.writeBlocked(response, scannerDecision);
                return;
            }
            decision = scannerDecision;
        }

        // Module 3B: Optional W3C Sec-Fetch-Site cross-site mutation CSRF guard (auto-enabled in Under-Attack Lockdown)
        if ((blockCrossSiteMutations || engine.isUnderAttackLockdown())
                && !rawPath.startsWith("/api/v1/webhooks/")
                && !rawPath.startsWith("/api/webhooks/")
                && browserInspector.isDisallowedCrossSiteMutation(
                        request.getMethod(),
                        request.getHeader("Sec-Fetch-Site"),
                        request.getHeader("Origin"))) {
            ShieldDecision csrfDecision = engine.reportModuleViolation(
                    preContext,
                    SecurityEventType.CROSS_SITE_CSRF_BLOCKED,
                    BlockReason.CROSS_SITE_MUTATION_BLOCKED,
                    403,
                    60L,
                    false,
                    "sec-fetch-site-cross-site"
            );
            if (!csrfDecision.allowed()) {
                ProblemResponseWriter.writeBlocked(response, csrfDecision);
                return;
            }
            decision = csrfDecision;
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
