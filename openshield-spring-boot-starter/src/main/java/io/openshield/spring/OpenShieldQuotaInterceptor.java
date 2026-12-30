package io.openshield.spring;

import io.openshield.core.ShieldDecision;
import io.openshield.core.ShieldEngine;
import io.openshield.core.ShieldRequestContext;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.web.method.HandlerMethod;
import org.springframework.web.servlet.HandlerInterceptor;
import org.springframework.web.servlet.HandlerMapping;

import java.util.Map;

/**
 * Stage 2 (Post-Auth) Spring MVC interceptor running after Spring Security JWT authentication.
 */
public class OpenShieldQuotaInterceptor implements HandlerInterceptor {

    private final ShieldEngine engine;
    private final TrustedClientIpResolver ipResolver;
    private final VerifiedActorResolver actorResolver;

    public OpenShieldQuotaInterceptor(
            ShieldEngine engine,
            TrustedClientIpResolver ipResolver,
            VerifiedActorResolver actorResolver
    ) {
        this.engine = engine;
        this.ipResolver = ipResolver;
        this.actorResolver = actorResolver;
    }

    @Override
    public boolean preHandle(
            HttpServletRequest request,
            HttpServletResponse response,
            Object handler
    ) throws Exception {
        Object ipAttr = request.getAttribute(OpenShieldFilter.ATTR_CLIENT_IP);
        String clientIp = (ipAttr instanceof String s) ? s : ipResolver.resolve(request);

        Object pathAttr = request.getAttribute(OpenShieldFilter.ATTR_RAW_PATH);
        String rawPath = (pathAttr instanceof String s) ? s : OpenShieldFilter.extractRawPath(request);

        Object fpAttr = request.getAttribute(OpenShieldFilter.ATTR_SESSION_FINGERPRINT);
        String sessionFp = (fpAttr instanceof String s)
                ? s
                : SessionFingerprintExtractor.extractBearerFingerprint(request);

        VerifiedActorResolver.ResolvedActor actor = actorResolver.resolve(request);
        ShieldRequestContext verifiedContext = new ShieldRequestContext(
                request.getMethod(),
                rawPath,
                clientIp,
                actor.actorId(),
                actor.tier(),
                sessionFp
        );
        request.setAttribute(OpenShieldFilter.ATTR_VERIFIED_CONTEXT, verifiedContext);

        ShieldQuota quotaAnnotation = findQuotaAnnotation(handler);
        String quotaName = (quotaAnnotation != null) ? quotaAnnotation.name() : null;
        int explicitCost = (quotaAnnotation != null) ? quotaAnnotation.cost() : 0;

        String explicitResourceKey = resolveProtectedResourceKey(request, handler);

        ShieldEngine.QuotaDecision quotaResult = engine.evaluatePostAuthQuota(
                verifiedContext,
                quotaName,
                explicitCost,
                explicitResourceKey
        );

        if (quotaResult.limitCapacity() > 0) {
            response.setHeader(ProblemResponseWriter.HEADER_RATELIMIT_LIMIT, String.valueOf(quotaResult.limitCapacity()));
            response.setHeader(ProblemResponseWriter.HEADER_RATELIMIT_REMAINING, String.valueOf(quotaResult.remainingTokens()));
        }

        ShieldDecision decision = quotaResult.decision();
        if (!decision.allowed()) {
            ProblemResponseWriter.writeBlocked(response, decision);
            return false;
        }

        if (decision.wouldBlockInEnforce()) {
            response.setHeader(ProblemResponseWriter.HEADER_SHIELD_OBSERVED, decision.reason().name());
        }

        return true;
    }

    private static ShieldQuota findQuotaAnnotation(Object handler) {
        if (!(handler instanceof HandlerMethod hm)) {
            return null;
        }
        ShieldQuota onMethod = hm.getMethodAnnotation(ShieldQuota.class);
        if (onMethod != null) {
            return onMethod;
        }
        return hm.getBeanType().getAnnotation(ShieldQuota.class);
    }

    private static String resolveProtectedResourceKey(HttpServletRequest request, Object handler) {
        if (!(handler instanceof HandlerMethod hm)) {
            return null;
        }
        ShieldProtectedResource ann = hm.getMethodAnnotation(ShieldProtectedResource.class);
        if (ann == null) {
            ann = hm.getBeanType().getAnnotation(ShieldProtectedResource.class);
        }
        if (ann == null || ann.pathVariable().isBlank()) {
            return null;
        }
        Object varsAttr = request.getAttribute(HandlerMapping.URI_TEMPLATE_VARIABLES_ATTRIBUTE);
        if (varsAttr instanceof Map<?, ?> vars) {
            Object val = vars.get(ann.pathVariable());
            if (val != null && !val.toString().isBlank()) {
                return ann.category() + ":" + val.toString().trim();
            }
        }
        return null;
    }
}
