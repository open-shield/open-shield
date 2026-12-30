import { ShieldEngine, resolveTrustedClientIp } from "./engine.js";
import type { NextShieldOptions, SecurityEvent, ShieldDecision } from "./types.js";

export * from "./types.js";
export * from "./headers.js";
export * from "./cspReportGuard.js";
export * from "./negativeLookupGuard.js";
export { ShieldEngine, resolveTrustedClientIp, fingerprintToken } from "./engine.js";

export const HEADER_SHIELD_OBSERVED = "X-OpenShield-Observed";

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

function buildBlockedResponse(decision: ShieldDecision): Response {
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
      : decision.reason === "PRE_AUTH_BURST" || decision.reason === "COST_QUOTA_EXCEEDED"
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
  const engine = new ShieldEngine({
    ...options,
    onEvent: options.onEvent ?? defaultConsoleSink,
  });

  return {
    engine,

    resolveClientIp(request: Request): string {
      return resolveTrustedClientIp(request.headers, ipStrategy);
    },

    evaluateRequest(request: Request): { decision: ShieldDecision; clientIp: string; rawPath: string } {
      const clientIp = resolveTrustedClientIp(request.headers, ipStrategy);
      const rawPath = extractRawPathWithSearch(request);
      const decision = engine.evaluateRequest(request.method, rawPath, clientIp);
      return { decision, clientIp, rawPath };
    },

    snapshot() {
      return engine.snapshot();
    },

    pardonIp(clientIp: string) {
      engine.pardonIp(clientIp);
    },

    /**
     * Wraps a Next.js `proxy(request)` handler with pre-auth Honeypot, Path Traversal,
     * Quarantine, and Burst protection plus post-response Enumeration tracking.
     */
    wrapProxy<Req extends Request, Res extends Response>(
      handler: (request: Req) => Promise<Res> | Res,
    ): (request: Req) => Promise<Res | Response> {
      return async (request: Req): Promise<Res | Response> => {
        const clientIp = resolveTrustedClientIp(request.headers, ipStrategy);
        const rawPath = extractRawPathWithSearch(request);
        const decision = engine.evaluateRequest(request.method, rawPath, clientIp);

        if (!decision.allowed) {
          return buildBlockedResponse(decision);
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
  };
}
