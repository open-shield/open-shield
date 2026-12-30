package io.openshield.spring;

import io.openshield.core.ShieldDecision;
import io.openshield.core.ShieldEngine;
import io.openshield.core.ShieldRequestContext;
import io.openshield.core.bola.BolaGuard;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.web.method.HandlerMethod;
import org.springframework.web.servlet.HandlerInterceptor;
import org.springframework.web.servlet.HandlerMapping;

import java.util.Map;

/**
 * Stage 2 (Post-Auth) Spring MVC interceptor running after Spring Security JWT authentication:
 * enforces Token-Bucket cost quotas, Shared-Wi-Fi NAT immunity, Distinct-Resource DLP,
 * declarative {@link ShieldOwnedResource} BOLA/IDOR checks, and zero-code BOLA probe detection.
 */
public class OpenShieldQuotaInterceptor implements HandlerInterceptor {

    private static final String ATTR_EXPLICIT_RESOURCE_KEY = "io.openshield.explicitResourceKey";

    private final ShieldEngine engine;
    private final TrustedClientIpResolver ipResolver;
    private final VerifiedActorResolver actorResolver;
    private final BolaGuard bolaGuard;

    public OpenShieldQuotaInterceptor(
            ShieldEngine engine,
            TrustedClientIpResolver ipResolver,
            VerifiedActorResolver actorResolver
    ) {
        this(engine, ipResolver, actorResolver, null);
    }

    public OpenShieldQuotaInterceptor(
            ShieldEngine engine,
            TrustedClientIpResolver ipResolver,
            VerifiedActorResolver actorResolver,
            BolaGuard bolaGuard
    ) {
        this.engine = engine;
        this.ipResolver = ipResolver;
        this.actorResolver = actorResolver;
        this.bolaGuard = bolaGuard;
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
        if (explicitResourceKey != null) {
            request.setAttribute(ATTR_EXPLICIT_RESOURCE_KEY, explicitResourceKey);
        }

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

        // Ring 2B — Declarative @ShieldOwnedResource BOLA / IDOR ownership guard
        if (bolaGuard != null) {
            ShieldOwnedResource ownedAnn = findOwnedResourceAnnotation(handler);
            if (ownedAnn != null) {
                String targetId = extractTargetResourceId(request, ownedAnn.idParam());
                ShieldDecision bolaDecision = bolaGuard.verifyOwnership(
                        verifiedContext,
                        ownedAnn.resourceType(),
                        targetId,
                        ownedAnn.allowTrustedBypass(),
                        ownedAnn.stealthNotFound()
                );
                if (!bolaDecision.allowed()) {
                    ProblemResponseWriter.writeBlocked(response, bolaDecision);
                    return false;
                }
                if (bolaDecision.wouldBlockInEnforce()) {
                    response.setHeader(ProblemResponseWriter.HEADER_SHIELD_OBSERVED, bolaDecision.reason().name());
                }
            }
        }

        return true;
    }

    @Override
    public void afterCompletion(
            HttpServletRequest request,
            HttpServletResponse response,
            Object handler,
            Exception ex
    ) {
        if (bolaGuard == null) {
            return;
        }
        int status = response.getStatus();
        if (status != 403 && status != 404) {
            return;
        }
        Object ctxAttr = request.getAttribute(OpenShieldFilter.ATTR_VERIFIED_CONTEXT);
        if (!(ctxAttr instanceof ShieldRequestContext verifiedContext)) {
            return;
        }
        Object explicitKeyAttr = request.getAttribute(ATTR_EXPLICIT_RESOURCE_KEY);
        String resourceKey = (explicitKeyAttr instanceof String s && !s.isBlank())
                ? s
                : engine.extractProtectedResourceKey(verifiedContext.rawPath());
        if (resourceKey != null) {
            bolaGuard.recordDeniedResourceProbe(verifiedContext, resourceKey, status);
        }
    }

    private static ShieldQuota findQuotaAnnotation(Object handler) {
        if (!(handler instanceof HandlerMethod hm)) {
            return null;
        }
        ShieldQuota onMethod = hm.getMethodAnnotation(ShieldQuota.class);
        return (onMethod != null) ? onMethod : hm.getBeanType().getAnnotation(ShieldQuota.class);
    }

    private static ShieldOwnedResource findOwnedResourceAnnotation(Object handler) {
        if (!(handler instanceof HandlerMethod hm)) {
            return null;
        }
        ShieldOwnedResource onMethod = hm.getMethodAnnotation(ShieldOwnedResource.class);
        return (onMethod != null) ? onMethod : hm.getBeanType().getAnnotation(ShieldOwnedResource.class);
    }

    private static String extractTargetResourceId(HttpServletRequest request, String paramName) {
        if (paramName == null || paramName.isBlank()) {
            return null;
        }
        Object varsAttr = request.getAttribute(HandlerMapping.URI_TEMPLATE_VARIABLES_ATTRIBUTE);
        if (varsAttr instanceof Map<?, ?> vars) {
            Object val = vars.get(paramName);
            if (val != null && !val.toString().isBlank()) {
                return val.toString().trim();
            }
        }
        String queryVal = request.getParameter(paramName);
        return (queryVal != null && !queryVal.isBlank()) ? queryVal.trim() : null;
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
        String val = extractTargetResourceId(request, ann.pathVariable());
        return (val != null) ? ann.category() + ":" + val : null;
    }
}
