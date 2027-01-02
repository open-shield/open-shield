import {
  ShieldEngine,
  boundStoreKey,
  extractBearerFingerprint,
  fingerprintToken,
  invalidPeerFallbackCount,
  normalizeIpLiteral,
  resolveTrustedClientIp,
} from "./engine.js";
import type { createBolaGuard } from "./bolaShield.js";
import { isDisallowedCrossSiteMutation, isOffensiveScannerUserAgent } from "./formShield.js";
import type { ActorTier, NextShieldOptions, SecurityEvent, ShieldDecision } from "./types.js";

export * from "./types.js";
export * from "./headers.js";
export * from "./cspReportGuard.js";
export * from "./negativeLookupGuard.js";
export * from "./formShield.js";
export * from "./aiShield.js";
export * from "./aiPipeline.js";
export * from "./bolaShield.js";
export * from "./controlPlane.js";
export {
  ShieldEngine,
  boundStoreKey,
  extractBearerFingerprint,
  fingerprintToken,
  invalidPeerFallbackCount,
  normalizeIpLiteral,
  resolveTrustedClientIp,
};

export const HEADER_SHIELD_OBSERVED = "X-OpenShield-Observed";
export const HEADER_RATELIMIT_LIMIT = "X-RateLimit-Limit";
export const HEADER_RATELIMIT_REMAINING = "X-RateLimit-Remaining";

export interface VerifiedRouteActor {
  readonly actorId: string | null;
  readonly tier?: ActorTier;
  readonly sessionFingerprint?: string | null;
}

export interface WrapRouteHandlerOptions<Ctx = unknown> {
  /** Resolves the caller's verified server-side identity (NextAuth, Clerk, Supabase JWT, etc.). Never pass unverified client headers. */
  readonly resolveActor: (
    request: Request,
    context: Ctx,
  ) => Promise<VerifiedRouteActor> | VerifiedRouteActor;
  /** Optional explicit route token-bucket cost override (`@ShieldQuota` equivalent). */
  readonly cost?: number;
  /** Optional explicit DLP/BOLA protected resource key (`category:id` or resolver). */
  readonly resourceKey?: string | ((request: Request, context: Ctx) => string | null);
  /** Optional declarative Ring 2B BOLA/IDOR ownership check + post-403/404 behavioral probe tracking (`@ShieldOwnedResource` equivalent). */
  readonly bola?: {
    readonly guard: ReturnType<typeof createBolaGuard>;
    readonly resourceType: string;
    readonly resolveResourceId?: (
      request: Request,
      context: Ctx,
    ) => Promise<string | null> | string | null;
    readonly allowTrustedBypass?: boolean;
    readonly stealthNotFound?: boolean;
  };
}

function defaultConsoleSink(event: SecurityEvent): void {
  console.warn("[OpenShield:Next]", {
    type: event.type,
    enforced: event.enforced,
    reason: event.reason,
    actor: event.actorHash,
    method: event.method,
    path: event.sanitizedPath,
    strike: event.strikeCount,
    banSec: event.banDurationSeconds,
    rule: event.matchedRule,
  });
}

function buildBlockedResponse(
  decision: ShieldDecision,
  extraHeaders?: Record<string, string>,
): Response {
  const isRevoked = decision.httpStatus === 401 || decision.reason === "SESSION_REVOKED";
  const status = isRevoked ? 401 : decision.httpStatus;
  const title =
    status === 401
      ? "Session Terminated for Security"
      : status === 429
        ? "Too Many Requests"
        : "Forbidden";
  const detail =
    status === 401
      ? "Anomalous automated activity was detected on this session. Please sign in again to continue."
      : decision.reason === "PRE_AUTH_BURST" ||
          decision.reason === "COST_QUOTA_EXCEEDED" ||
          decision.reason === "SENTINEL_ROUTE_THROTTLE"
        ? "Too many requests. Please wait before retrying."
        : "Access temporarily restricted by security policy.";
  const code =
    status === 401 ? "UNAUTHORIZED" : status === 429 ? "TOO_MANY_REQUESTS" : "FORBIDDEN";

  const body = JSON.stringify({
    type: "about:blank",
    title,
    status,
    detail,
    code,
    reason: decision.reason,
    retryAfter: decision.retryAfterSeconds,
  });

  const headers: Record<string, string> = {
    ...extraHeaders,
    "Content-Type": "application/problem+json; charset=utf-8",
    "Cache-Control": "no-store",
  };
  if (status !== 401) {
    headers["Retry-After"] = String(decision.retryAfterSeconds);
  }

  return new Response(body, { status, headers });
}

function extractRawPathWithSearch(request: Request): string {
  try {
    const url = new URL(request.url);
    return `${url.pathname}${url.search}`;
  } catch {
    return "/";
  }
}

/**
 * Creates an OpenShield runtime guard for Next.js 15/16 `src/proxy.ts` (or `middleware.ts`).
 */
export function createNextShield(options: NextShieldOptions = {}) {
  const ipStrategy = options.ipStrategy ?? "rightmost_forwarded_for";
  const ipOptions = {
    trustedProxies: options.trustedProxies,
    maxTrustedProxyHops: options.maxTrustedProxyHops,
    requireTrustedPeer: options.requireTrustedPeer,
  };
  const deferIpQuarantine = options.deferIpQuarantineToPostAuth ?? false;
  const resolveSessionFp = (request: Request): string | null =>
    options.extractSessionFingerprint
      ? options.extractSessionFingerprint(request)
      : extractBearerFingerprint(request.headers);
  const blockOffensiveScanners = options.browser?.blockOffensiveScanners ?? true;
  const blockCrossSiteMutations = options.browser?.blockCrossSiteMutations ?? false;
  const allowedCrossSiteOrigins = options.browser?.allowedCrossSiteOrigins ?? [];
  const honeypotBanSec = Math.max(60, options.honeypot?.banSeconds ?? 86_400);
  const engine = new ShieldEngine({
    ...options,
    onEvent: options.onEvent ?? defaultConsoleSink,
  });

  return {
    engine,

    resolveClientIp(request: Request, directFallback?: string | null): string {
      return resolveTrustedClientIp(request.headers, ipStrategy, directFallback, ipOptions);
    },

    evaluateRequest(request: Request): {
      decision: ShieldDecision;
      clientIp: string;
      rawPath: string;
      sessionFingerprint: string | null;
    } {
      const clientIp = resolveTrustedClientIp(request.headers, ipStrategy, null, ipOptions);
      const rawPath = extractRawPathWithSearch(request);
      const sessionFingerprint = resolveSessionFp(request);
      const decision = engine.evaluateRequest(
        request.method,
        rawPath,
        clientIp,
        Boolean(deferIpQuarantine && sessionFingerprint),
        sessionFingerprint,
      );
      return { decision, clientIp, rawPath, sessionFingerprint };
    },

    snapshot() {
      return engine.snapshot();
    },

    pardonIp(clientIp: string) {
      engine.pardonIp(clientIp);
    },

    /**
     * Wraps a Next.js `proxy(request)` handler with pre-auth Session Revocation (`sfp_<32hex>`),
     * Honeypot, Path Traversal, Quarantine, Offensive Scanner UA, Cross-Site CSRF, and Burst protection
     * plus post-response Enumeration tracking.
     */
    wrapProxy<Req extends Request, Res extends Response>(
      handler: (request: Req) => Promise<Res> | Res,
    ): (request: Req) => Promise<Res | Response> {
      return async (request: Req): Promise<Res | Response> => {
        const clientIp = resolveTrustedClientIp(request.headers, ipStrategy, null, ipOptions);
        const rawPath = extractRawPathWithSearch(request);
        const sessionFp = resolveSessionFp(request);
        let decision = engine.evaluateRequest(
          request.method,
          rawPath,
          clientIp,
          Boolean(deferIpQuarantine && sessionFp),
          sessionFp,
        );

        if (!decision.allowed) {
          return buildBlockedResponse(decision);
        }

        if (
          blockOffensiveScanners &&
          isOffensiveScannerUserAgent(request.headers.get("user-agent"))
        ) {
          const scannerDecision = engine.reportModuleViolation(
            request.method,
            rawPath,
            clientIp,
            null,
            "ANONYMOUS",
            "OFFENSIVE_SCANNER_DETECTED",
            "OFFENSIVE_SCANNER_UA",
            403,
            honeypotBanSec,
            true,
            "offensive-scanner-ua",
          );
          if (!scannerDecision.allowed) {
            return buildBlockedResponse(scannerDecision);
          }
          decision = scannerDecision;
        }

        if (
          (blockCrossSiteMutations || engine.isUnderAttackLockdown()) &&
          !rawPath.startsWith("/api/v1/webhooks/") &&
          !rawPath.startsWith("/api/webhooks/") &&
          isDisallowedCrossSiteMutation(request.method, request.headers, allowedCrossSiteOrigins)
        ) {
          const csrfDecision = engine.reportModuleViolation(
            request.method,
            rawPath,
            clientIp,
            null,
            "ANONYMOUS",
            "CROSS_SITE_CSRF_BLOCKED",
            "CROSS_SITE_MUTATION_BLOCKED",
            403,
            60,
            false,
            "sec-fetch-site-cross-site",
          );
          if (!csrfDecision.allowed) {
            return buildBlockedResponse(csrfDecision);
          }
          decision = csrfDecision;
        }

        const response = await handler(request);

        if (decision.wouldBlockInEnforce) {
          try {
            response.headers.set(HEADER_SHIELD_OBSERVED, decision.reason);
          } catch {
            // Immutable response headers (e.g. certain redirects); ignore safely.
          }
        }

        engine.recordResponseStatus(request.method, rawPath, clientIp, response.status);
        return response;
      };
    },

    /**
     * Stage 2 (Post-Auth) declarative wrapper for Next.js App Router Route Handlers (`OpenShieldQuotaInterceptor` parity):
     * resolves verified actor identity, enforces Token-Bucket quotas, Shared-Wi-Fi NAT immunity,
     * Distinct-Resource DLP, declarative BOLA ownership, and post-response 403/404 behavioral BOLA probe detection.
     */
    wrapRouteHandler<Req extends Request = Request, Ctx = unknown, Res extends Response = Response>(
      routeOptions: WrapRouteHandlerOptions<Ctx>,
      handler: (request: Req, context: Ctx) => Promise<Res> | Res,
    ): (request: Req, context: Ctx) => Promise<Res | Response> {
      return async (request: Req, context: Ctx): Promise<Res | Response> => {
        const clientIp = resolveTrustedClientIp(request.headers, ipStrategy, null, ipOptions);
        const rawPath = extractRawPathWithSearch(request);
        const headerFp = resolveSessionFp(request);

        let verified: VerifiedRouteActor = { actorId: null, tier: "ANONYMOUS", sessionFingerprint: headerFp };
        try {
          verified = await routeOptions.resolveActor(request, context);
        } catch {
          verified = { actorId: null, tier: "ANONYMOUS", sessionFingerprint: headerFp };
        }
        const actorId = verified.actorId?.trim() || null;
        const tier: ActorTier = verified.tier ?? (actorId ? "STANDARD" : "ANONYMOUS");
        const sessionFp = verified.sessionFingerprint?.trim() || headerFp;

        const explicitResKey =
          typeof routeOptions.resourceKey === "function"
            ? routeOptions.resourceKey(request, context)
            : (routeOptions.resourceKey ?? null);

        const quotaResult = engine.evaluatePostAuthQuota(
          request.method,
          rawPath,
          clientIp,
          actorId,
          tier,
          routeOptions.cost ?? 0,
          sessionFp,
          explicitResKey,
        );

        const rateHeaders: Record<string, string> = {};
        if (quotaResult.limitCapacity > 0) {
          rateHeaders[HEADER_RATELIMIT_LIMIT] = String(quotaResult.limitCapacity);
          rateHeaders[HEADER_RATELIMIT_REMAINING] = String(quotaResult.remainingTokens);
        }

        let observedReason = quotaResult.decision.wouldBlockInEnforce
          ? quotaResult.decision.reason
          : null;

        if (!quotaResult.decision.allowed) {
          return buildBlockedResponse(quotaResult.decision, rateHeaders);
        }

        let resolvedBolaId: string | null = null;
        if (routeOptions.bola) {
          if (routeOptions.bola.resolveResourceId) {
            try {
              resolvedBolaId = await routeOptions.bola.resolveResourceId(request, context);
            } catch {
              resolvedBolaId = null;
            }
            const bolaDecision = await routeOptions.bola.guard.verifyOwnership({
              method: request.method,
              rawPath,
              clientIp,
              actorId,
              actorTier: tier,
              sessionFingerprint: sessionFp,
              resourceType: routeOptions.bola.resourceType,
              resourceId: resolvedBolaId,
              allowTrustedBypass: routeOptions.bola.allowTrustedBypass,
              stealthNotFound: routeOptions.bola.stealthNotFound,
            });
            if (!bolaDecision.allowed) {
              return buildBlockedResponse(bolaDecision, rateHeaders);
            }
            if (bolaDecision.wouldBlockInEnforce) {
              observedReason = bolaDecision.reason;
            }
          }
        }

        const response = await handler(request, context);

        try {
          for (const [hk, hv] of Object.entries(rateHeaders)) {
            response.headers.set(hk, hv);
          }
          if (observedReason) {
            response.headers.set(HEADER_SHIELD_OBSERVED, observedReason);
          }
        } catch {
          // Immutable headers; ignore safely.
        }

        if (routeOptions.bola && (response.status === 403 || response.status === 404)) {
          const probeResKey =
            explicitResKey ||
            (resolvedBolaId ? `${routeOptions.bola.resourceType}:${resolvedBolaId}` : null) ||
            engine.extractProtectedResourceKey(rawPath);
          if (probeResKey) {
            routeOptions.bola.guard.recordDeniedResourceProbe({
              method: request.method,
              rawPath,
              clientIp,
              actorId,
              actorTier: tier,
              sessionFingerprint: sessionFp,
              resourceKey: probeResKey,
              httpStatus: response.status,
            });
          }
        }

        engine.recordResponseStatus(request.method, rawPath, clientIp, response.status, tier, actorId);
        return response;
      };
    },
  };
}
