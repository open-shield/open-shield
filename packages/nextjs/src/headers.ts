export interface SecurityHeaderEntry {
  key: string;
  value: string;
}

export interface HardenedHeadersOptions {
  /** HSTS max-age in seconds. Default: 31536000 (1 year) */
  readonly hstsMaxAgeSeconds?: number;
  readonly hstsIncludeSubDomains?: boolean;
  /** Cross-Origin-Opener-Policy. Default: "same-origin-allow-popups" (OAuth popup compatible) */
  readonly crossOriginOpenerPolicy?: "same-origin" | "same-origin-allow-popups" | "unsafe-none";
  readonly permissionsPolicy?: string;
  /** Allowed form-action origins in enforced CSP. Default: ["'self'"] */
  readonly enforcedFormActionOrigins?: readonly string[];
  readonly contentSecurityPolicyReportOnly?: string;
}

/**
 * Builds static-prerender-safe security headers (preserves Next.js SSG/ISR caching while
 * enforcing 1-year HSTS, COOP window isolation, clickjacking deny, and form-action locking).
 */
export function buildHardenedSecurityHeaders(
  options: HardenedHeadersOptions = {},
): SecurityHeaderEntry[] {
  const hstsMaxAge = options.hstsMaxAgeSeconds ?? 31_536_000;
  const includeSubDomains = options.hstsIncludeSubDomains ?? true;
  const hstsValue = includeSubDomains
    ? `max-age=${hstsMaxAge}; includeSubDomains`
    : `max-age=${hstsMaxAge}`;

  const formActions = (options.enforcedFormActionOrigins ?? ["'self'"]).join(" ");
  const enforceCsp = [
    "frame-ancestors 'none'",
    "base-uri 'self'",
    "object-src 'none'",
    `form-action ${formActions}`,
  ].join("; ");

  const headers: SecurityHeaderEntry[] = [
    { key: "Strict-Transport-Security", value: hstsValue },
    { key: "X-Content-Type-Options", value: "nosniff" },
    { key: "Referrer-Policy", value: "strict-origin-when-cross-origin" },
    { key: "X-Frame-Options", value: "DENY" },
    {
      key: "Cross-Origin-Opener-Policy",
      value: options.crossOriginOpenerPolicy ?? "same-origin-allow-popups",
    },
    { key: "X-Permitted-Cross-Domain-Policies", value: "none" },
    {
      key: "Permissions-Policy",
      value:
        options.permissionsPolicy ??
        "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
    },
    { key: "Content-Security-Policy", value: enforceCsp },
  ];

  if (options.contentSecurityPolicyReportOnly) {
    headers.push({
      key: "Content-Security-Policy-Report-Only",
      value: options.contentSecurityPolicyReportOnly,
    });
  }

  return headers;
}
