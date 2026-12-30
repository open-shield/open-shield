package io.openshield.spring;

import io.openshield.core.ShieldDecision;
import io.openshield.core.ShieldEngine;
import io.openshield.core.ShieldRequestContext;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.web.method.HandlerMethod;
import org.springframework.web.servlet.HandlerInterceptor;

/**
 * Stage 2 (Post-Auth) Spring MVC interceptor running after Spring Security JWT authentication.
 * <p>
 * Resolves the caller's cryptographically verified {@code ActorTier}, enforces deferred IP
 * quarantines on non-trusted callers, and evaluates Cost-Weighted Token Buckets (via YAML
 * route rules or {@link ShieldQuota} method/class annotations).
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

        VerifiedActorResolver.ResolvedActor actor = actorResolver.resolve(request);
        ShieldRequestContext verifiedContext = new ShieldRequestContext(
                request.getMethod(),
                rawPath,
                clientIp,
                actor.actorId(),
                actor.tier()
        );
        request.setAttribute(OpenShieldFilter.ATTR_VERIFIED_CONTEXT, verifiedContext);

        ShieldQuota annotation = findQuotaAnnotation(handler);
        String quotaName = (annotation != null) ? annotation.name() : null;
        int explicitCost = (annotation != null) ? annotation.cost() : 0;

        ShieldEngine.QuotaDecision quotaResult = engine.evaluatePostAuthQuota(
                verifiedContext,
                quotaName,
                explicitCost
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
}
