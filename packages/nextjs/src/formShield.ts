import { hmacSha256Prefix32Hex } from "./privacy.js";

export type FormViolation =
  | "NONE"
  | "HONEYPOT_FIELD_FILLED"
  | "TIMING_TOKEN_MISSING_OR_INVALID"
  | "SUBMITTED_TOO_FAST"
  | "TIMING_TOKEN_EXPIRED";

export interface FormVerdict {
  readonly humanLikely: boolean;
  readonly violation: FormViolation;
  readonly elapsedMillis: number;
}

export interface FormShieldOptions {
  readonly secretSeed?: string;
  readonly minFillMillis?: number;
  readonly maxTokenAgeMillis?: number;
  readonly requireTimingToken?: boolean;
  readonly clock?: () => number;
}

const TOKEN_PREFIX = "ost1.";
const MAX_TIMING_TOKEN_LENGTH = 128;

const OFFENSIVE_SCANNER_SIGNATURES = [
  "sqlmap",
  "nikto",
  "nuclei",
  "zgrab",
  "masscan",
  "dirbuster",
  "gobuster",
  "wfuzz",
  "acunetix",
  "nessus",
  "havij",
] as const;

const MUTATING_METHODS = new Set(["POST", "PUT", "PATCH", "DELETE"]);

function constantTimeEquals(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

/**
 * Module 3 — Zero-CAPTCHA Public Form Anti-Spam Shield for Next.js / Edge / Node.
 */
export function createFormShield(options: FormShieldOptions = {}) {
  const clock = options.clock ?? (() => Date.now());
  const minFillMillis = Math.max(200, options.minFillMillis ?? 1_200);
  const maxTokenAgeMillis = Math.max(60_000, options.maxTokenAgeMillis ?? 86_400_000);
  const requireTimingToken = options.requireTimingToken ?? true;
  const trimmedSeed = options.secretSeed?.trim();
  const secretBytes = trimmedSeed
    ? new TextEncoder().encode(trimmedSeed)
    : globalThis.crypto.getRandomValues(new Uint8Array(32));

  const signTimestamp = (issuedAt: number): string =>
    hmacSha256Prefix32Hex(secretBytes, String(Math.trunc(issuedAt)));

  return {
    /** Mints a 128-bit HMAC-SHA256 signed timestamp token byte-for-byte compatible with Java `FormShield`. */
    issueTimestampToken(): string {
      const now = Math.trunc(clock());
      return `${TOKEN_PREFIX}${now}.${signTimestamp(now)}`;
    },

    /** Verifies decoy honeypot input + signed render-timestamp token. */
    verifySubmission(
      honeypotValue: string | null | undefined,
      timingToken: string | null | undefined,
    ): FormVerdict {
      if (honeypotValue && honeypotValue.trim().length > 0) {
        return { humanLikely: false, violation: "HONEYPOT_FIELD_FILLED", elapsedMillis: 0 };
      }
      if (!timingToken || !timingToken.trim()) {
        return requireTimingToken
          ? { humanLikely: false, violation: "TIMING_TOKEN_MISSING_OR_INVALID", elapsedMillis: 0 }
          : { humanLikely: true, violation: "NONE", elapsedMillis: 0 };
      }
      const trimmed = timingToken.trim();
      if (trimmed.length > MAX_TIMING_TOKEN_LENGTH || !trimmed.startsWith(TOKEN_PREFIX)) {
        return { humanLikely: false, violation: "TIMING_TOKEN_MISSING_OR_INVALID", elapsedMillis: 0 };
      }
      const rest = trimmed.slice(TOKEN_PREFIX.length);
      const dotIdx = rest.indexOf(".");
      if (dotIdx <= 0 || dotIdx + 1 >= rest.length) {
        return { humanLikely: false, violation: "TIMING_TOKEN_MISSING_OR_INVALID", elapsedMillis: 0 };
      }
      const tsPart = rest.slice(0, dotIdx);
      if (!/^\d{1,16}$/.test(tsPart)) {
        return { humanLikely: false, violation: "TIMING_TOKEN_MISSING_OR_INVALID", elapsedMillis: 0 };
      }
      const issuedAt = Number.parseInt(tsPart, 10);
      if (!Number.isFinite(issuedAt)) {
        return { humanLikely: false, violation: "TIMING_TOKEN_MISSING_OR_INVALID", elapsedMillis: 0 };
      }
      const providedSig = rest.slice(dotIdx + 1).toLowerCase();
      if (providedSig.length !== 32 || !constantTimeEquals(providedSig, signTimestamp(issuedAt))) {
        return { humanLikely: false, violation: "TIMING_TOKEN_MISSING_OR_INVALID", elapsedMillis: 0 };
      }
      const elapsed = clock() - issuedAt;
      if (elapsed < 0) {
        return { humanLikely: false, violation: "TIMING_TOKEN_MISSING_OR_INVALID", elapsedMillis: elapsed };
      }
      if (elapsed < minFillMillis) {
        return { humanLikely: false, violation: "SUBMITTED_TOO_FAST", elapsedMillis: elapsed };
      }
      if (elapsed > maxTokenAgeMillis) {
        return { humanLikely: false, violation: "TIMING_TOKEN_EXPIRED", elapsedMillis: elapsed };
      }
      return { humanLikely: true, violation: "NONE", elapsedMillis: elapsed };
    },
  };
}

export function isOffensiveScannerUserAgent(userAgent: string | null | undefined): boolean {
  if (!userAgent) return false;
  const lower = userAgent.toLowerCase();
  return OFFENSIVE_SCANNER_SIGNATURES.some((sig) => lower.includes(sig));
}

export function isDisallowedCrossSiteMutation(
  method: string,
  headers: Headers,
  allowedCrossSiteOrigins: readonly string[] = [],
): boolean {
  if (!MUTATING_METHODS.has((method || "GET").toUpperCase())) return false;
  const secFetchSite = headers.get("sec-fetch-site")?.trim().toLowerCase();
  if (secFetchSite !== "cross-site") return false;
  const origin = headers.get("origin")?.trim().toLowerCase();
  if (origin && allowedCrossSiteOrigins.some((o) => o.toLowerCase() === origin)) {
    return false;
  }
  return true;
}
