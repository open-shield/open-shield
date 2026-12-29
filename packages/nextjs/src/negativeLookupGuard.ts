import { BoundedTtlStore, SlidingWindowCounter } from "./engine.js";

export interface NegativeLookupGuardOptions {
  /** Max cached negative (missing/404) keys in RAM. Default: 5000 */
  readonly maxEntries?: number;
  /** How long a known-missing key stays cached in ms. Default: 120_000 (2 min) */
  readonly negativeTtlMs?: number;
  /** Max upstream cache-miss lookups allowed per client IP per window. Default: 25 */
  readonly maxMissesPerIp?: number;
  /** Window duration in seconds for per-IP miss throttling. Default: 60 */
  readonly missWindowSeconds?: number;
  readonly clock?: () => number;
}

/**
 * Protects SSR/Proxy slug-redirect lookups (e.g. `/item/<uuid> -> /item/<slug>`)
 * from random-UUID cache-miss amplification floods against upstream APIs.
 */
export function createNegativeLookupGuard<T>(options: NegativeLookupGuardOptions = {}) {
  const clock = options.clock ?? (() => Date.now());
  const negativeTtlMs = Math.max(1_000, options.negativeTtlMs ?? 120_000);
  const maxMissesPerIp = Math.max(3, options.maxMissesPerIp ?? 25);
  const negativeStore = new BoundedTtlStore<true>(options.maxEntries ?? 5_000);
  const ipMissLimiter = new SlidingWindowCounter(
    options.missWindowSeconds ?? 60,
    options.maxEntries ?? 5_000,
  );

  return {
    async resolveOrNull(
      lookupKey: string,
      clientIp: string,
      fetcher: () => Promise<T | null>,
    ): Promise<T | null> {
      const now = clock();
      const normalizedKey = lookupKey.trim().toLowerCase();
      if (!normalizedKey) return null;

      // 1. Fast O(1) negative-cache hit: skip upstream fetch completely!
      if (negativeStore.get(normalizedKey, now)) {
        return null;
      }

      // 2. Per-IP miss budget check: if this IP is spraying random non-existent UUIDs, stop calling upstream.
      const ipKey = `miss:${clientIp || "unknown"}`;
      const budget = ipMissLimiter.tryAcquire(ipKey, maxMissesPerIp, 1, now);
      if (!budget.allowed) {
        return null;
      }

      const result = await fetcher();
      if (result === null || result === undefined) {
        negativeStore.set(normalizedKey, true, now + negativeTtlMs, clock());
        return null;
      }
      return result;
    },
  };
}
