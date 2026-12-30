import type { ShieldEngine } from "./engine.js";
import type { ActorTier, ShieldDecision } from "./types.js";

const HANDLE_PREFIX = "oid1";

function toBase64Url(input: string): string {
  const bytes = new TextEncoder().encode(input);
  let binary = "";
  for (const b of bytes) {
    binary += String.fromCharCode(b);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function fromBase64Url(encoded: string): string | null {
  try {
    const padded = encoded.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (encoded.length % 4)) % 4);
    const binary = atob(padded);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return new TextDecoder().decode(bytes);
  } catch {
    return null;
  }
}

function constantTimeHexEquals(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

/**
 * Ring 2B — Actor-Bound Cryptographic Opaque Resource Handles (`oid1.<b64url>.<mac32>`).
 * Byte-for-byte compatible with Java's `OpaqueIdSigner`.
 */
export function createOpaqueIdSigner(options: { readonly secretSeed?: string } = {}) {
  const secretBytes = new TextEncoder().encode(
    options.secretSeed?.trim() ||
      Array.from(globalThis.crypto.getRandomValues(new Uint8Array(32)), (b) =>
        b.toString(16).padStart(2, "0"),
      ).join(""),
  );

  async function computeMac32(actorId: string, resourceType: string, resourceId: string): Promise<string> {
    const key = await globalThis.crypto.subtle.importKey(
      "raw",
      secretBytes,
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["sign"],
    );
    const canonical = `${actorId}|${resourceType}|${resourceId}`;
    const sig = await globalThis.crypto.subtle.sign(
      "HMAC",
      key,
      new TextEncoder().encode(canonical),
    );
    return Array.from(new Uint8Array(sig).slice(0, 16), (b) =>
      b.toString(16).padStart(2, "0"),
    ).join("");
  }

  return {
    async sign(actorId: string, resourceType: string, resourceId: string): Promise<string> {
      const a = actorId.trim();
      const id = resourceId.trim();
      if (!a || !id) {
        throw new Error("actorId and resourceId must be non-blank");
      }
      const type = resourceType.trim() || "resource";
      const macHex = await computeMac32(a, type, id);
      return `${HANDLE_PREFIX}.${toBase64Url(id)}.${macHex}`;
    },

    async verifyAndDecode(
      actorId: string,
      resourceType: string,
      opaqueHandle: string,
    ): Promise<string | null> {
      const a = actorId.trim();
      if (!a || !opaqueHandle?.trim()) return null;
      const parts = opaqueHandle.trim().split(".");
      if (parts.length !== 3 || parts[0] !== HANDLE_PREFIX || !parts[1] || parts[2]!.length !== 32) {
        return null;
      }
      const decoded = fromBase64Url(parts[1]);
      if (!decoded) return null;
      const type = resourceType.trim() || "resource";
      const expected = await computeMac32(a, type, decoded);
      return constantTimeHexEquals(expected, parts[2]!.toLowerCase()) ? decoded : null;
    },
  };
}

export interface BolaOwnershipParams {
  readonly method: string;
  readonly rawPath: string;
  readonly clientIp: string;
  readonly actorId: string | null;
  readonly actorTier: ActorTier;
  readonly sessionFingerprint?: string | null;
  readonly resourceType: string;
  readonly resourceId: string | null;
  readonly allowTrustedBypass?: boolean;
  readonly stealthNotFound?: boolean;
}

/**
 * Ring 2B — Declarative Ownership & Behavioral BOLA/IDOR Guard for Next.js Route Handlers.
 */
export function createBolaGuard(options: {
  readonly engine: ShieldEngine;
  readonly isOwner?: (actorId: string, resourceType: string, resourceId: string) => Promise<boolean> | boolean;
  readonly windowSeconds?: number;
  readonly maxUnauthorizedProbes?: number;
  readonly maxDeniedStatusProbes?: number;
  readonly clock?: () => number;
}) {
  const { engine, isOwner } = options;
  const windowMs = Math.max(10, options.windowSeconds ?? 60) * 1000;
  const maxUnauthorized = Math.max(1, options.maxUnauthorizedProbes ?? 3);
  const maxDenied = Math.max(2, options.maxDeniedStatusProbes ?? 5);
  const clock = options.clock ?? (() => Date.now());

  const unauthorizedBuckets = new Map<string, { expiresAt: number; ids: Set<string> }>();
  const deniedBuckets = new Map<string, { expiresAt: number; ids: Set<string> }>();

  function trackDistinct(
    map: Map<string, { expiresAt: number; ids: Set<string> }>,
    key: string,
    resourceKey: string,
  ): number {
    const now = clock();
    const existing = map.get(key);
    if (!existing || existing.expiresAt <= now) {
      if (map.size >= 5_000) {
        const firstKey = map.keys().next().value;
        if (firstKey !== undefined) map.delete(firstKey);
      }
      const next = { expiresAt: now + windowMs, ids: new Set([resourceKey]) };
      map.set(key, next);
      return 1;
    }
    existing.ids.add(resourceKey);
    return existing.ids.size;
  }

  return {
    async verifyOwnership(params: BolaOwnershipParams): Promise<ShieldDecision> {
      if (params.allowTrustedBypass && params.actorTier === "TRUSTED") {
        return {
          allowed: true,
          wouldBlockInEnforce: false,
          reason: "NONE",
          httpStatus: 200,
          retryAfterSeconds: 0,
          strikeCount: 0,
          matchedRule: null,
        };
      }

      let owned = false;
      if (params.actorId?.trim() && params.resourceId?.trim() && isOwner) {
        try {
          owned = Boolean(
            await isOwner(params.actorId.trim(), params.resourceType, params.resourceId.trim()),
          );
        } catch {
          owned = false; // Fail-closed
        }
      }

      if (owned) {
        return {
          allowed: true,
          wouldBlockInEnforce: false,
          reason: "NONE",
          httpStatus: 200,
          retryAfterSeconds: 0,
          strikeCount: 0,
          matchedRule: null,
        };
      }

      const actorKey = `bola:${params.actorId ?? params.clientIp}:${params.sessionFingerprint ?? "nosession"}`;
      const resKey = `${params.resourceType}:${params.resourceId ?? "missing"}`;
      const count = trackDistinct(unauthorizedBuckets, actorKey, resKey);

      const status = count >= maxUnauthorized && params.sessionFingerprint ? 401 : params.stealthNotFound ? 404 : 403;
      const reason = status === 401 ? "SESSION_REVOKED" : "BOLA_IDOR_ATTEMPT";
      return engine.reportModuleViolation(
        params.method,
        params.rawPath,
        params.clientIp,
        params.actorId,
        params.actorTier,
        status === 401 ? "SESSION_COMPROMISED_REVOKED" : "BOLA_IDOR_BLOCKED",
        reason,
        status,
        0,
        false,
        `bola-ownership:${params.resourceType}:distinct=${count}`,
      );
    },

    recordDeniedResourceProbe(params: {
      readonly method: string;
      readonly rawPath: string;
      readonly clientIp: string;
      readonly actorId: string | null;
      readonly actorTier: ActorTier;
      readonly sessionFingerprint?: string | null;
      readonly resourceKey: string;
      readonly httpStatus: number;
    }): ShieldDecision {
      if (!params.actorId?.trim() || (params.httpStatus !== 403 && params.httpStatus !== 404)) {
        return {
          allowed: true,
          wouldBlockInEnforce: false,
          reason: "NONE",
          httpStatus: 200,
          retryAfterSeconds: 0,
          strikeCount: 0,
          matchedRule: null,
        };
      }
      const actorKey = `bola:${params.actorId}:${params.sessionFingerprint ?? "nosession"}`;
      const count = trackDistinct(deniedBuckets, actorKey, params.resourceKey);
      if (count < maxDenied) {
        return {
          allowed: true,
          wouldBlockInEnforce: false,
          reason: "NONE",
          httpStatus: 200,
          retryAfterSeconds: 0,
          strikeCount: 0,
          matchedRule: null,
        };
      }
      const status = params.sessionFingerprint ? 401 : 403;
      return engine.reportModuleViolation(
        params.method,
        params.rawPath,
        params.clientIp,
        params.actorId,
        params.actorTier,
        status === 401 ? "SESSION_COMPROMISED_REVOKED" : "BOLA_IDOR_BLOCKED",
        status === 401 ? "SESSION_REVOKED" : "BOLA_IDOR_ATTEMPT",
        status,
        0,
        false,
        `bola-denied-probe:${params.httpStatus}:distinct=${count}`,
      );
    },
  };
}
