import { SlidingWindowCounter, resolveTrustedClientIp } from "./engine.js";
import type { IpResolutionStrategy } from "./types.js";

export interface CspReportGuardOptions {
  readonly maxReportsPerIpPerMinute?: number;
  readonly maxGlobalReportsPerMinute?: number;
  readonly maxTrackedIps?: number;
  readonly ipStrategy?: IpResolutionStrategy;
  readonly trustedProxies?: readonly string[];
  readonly maxTrustedProxyHops?: number;
  readonly clock?: () => number;
}

/**
 * Per-IP + global sliding-window rate guard for `/api/csp-report`.
 * Prevents a single attacker IP from exhausting the global CSP telemetry budget
 * and blinding operators to real XSS/CSP violations affecting legitimate users.
 */
export function createCspReportGuard(options: CspReportGuardOptions = {}) {
  const clock = options.clock ?? (() => Date.now());
  const perIpLimit = Math.max(1, options.maxReportsPerIpPerMinute ?? 30);
  const globalLimit = Math.max(perIpLimit, options.maxGlobalReportsPerMinute ?? 600);
  const ipStrategy = options.ipStrategy ?? "rightmost_forwarded_for";

  const perIpCounter = new SlidingWindowCounter(60, options.maxTrackedIps ?? 10_000);
  const globalCounter = new SlidingWindowCounter(60, 128);

  return {
    shouldAcceptReport(request: Request): boolean {
      const now = clock();
      const clientIp = resolveTrustedClientIp(request.headers, ipStrategy, null, {
        trustedProxies: options.trustedProxies,
        maxTrustedProxyHops: options.maxTrustedProxyHops,
      });
      const ipDecision = perIpCounter.tryAcquire(`csp:${clientIp}`, perIpLimit, 1, now);
      if (!ipDecision.allowed) {
        return false;
      }
      const globalDecision = globalCounter.tryAcquire("csp:__global__", globalLimit, 1, now);
      return globalDecision.allowed;
    },
  };
}
