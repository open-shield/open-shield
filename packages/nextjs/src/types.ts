export type ShieldMode = "enforce" | "observe";

export type ActorTier = "ANONYMOUS" | "STANDARD" | "TRUSTED";

export type TrustedQuotaBehavior =
  | "revoke_session_and_alert"
  | "alert_only"
  | "enforce";

export type BlockReason =
  | "NONE"
  | "QUARANTINED"
  | "HONEYPOT_TRAP"
  | "PATH_TRAVERSAL"
  | "PRE_AUTH_BURST"
  | "ENUMERATION_THRESHOLD"
  | "COST_QUOTA_EXCEEDED"
  | "EXFILTRATION_VELOCITY_EXCEEDED"
  | "SESSION_REVOKED"
  | "TRUSTED_ANOMALY_OBSERVED"
  | "FORM_BOT_DETECTED"
  | "CROSS_SITE_MUTATION_BLOCKED"
  | "OFFENSIVE_SCANNER_UA"
  | "AI_PROMPT_INJECTION"
  | "AI_WALLET_BUDGET_EXCEEDED"
  | "BOLA_IDOR_ATTEMPT"
  | "AI_OUTPUT_PII_REDACTED"
  | "AI_RAG_INDIRECT_INJECTION"
  | "AI_CANARY_LEAK"
  | "SENTINEL_ROUTE_THROTTLE";

export type SecurityEventType =
  | "HONEYPOT_TRIGGERED"
  | "PATH_TRAVERSAL_DETECTED"
  | "PRE_AUTH_BURST_EXCEEDED"
  | "ENUMERATION_QUARANTINED"
  | "COST_QUOTA_EXCEEDED"
  | "EXFILTRATION_DETECTED"
  | "SESSION_COMPROMISED_REVOKED"
  | "TRUSTED_ACTOR_ANOMALY"
  | "FORM_BOT_BLOCKED"
  | "CROSS_SITE_CSRF_BLOCKED"
  | "OFFENSIVE_SCANNER_DETECTED"
  | "AI_PROMPT_INJECTION_BLOCKED"
  | "AI_WALLET_CIRCUIT_TRIPPED"
  | "BOLA_IDOR_BLOCKED"
  | "AI_OUTPUT_PII_REDACTED"
  | "AI_RAG_INDIRECT_INJECTION_BLOCKED"
  | "AI_CANARY_LEAK_DETECTED"
  | "SENTINEL_ROUTE_THROTTLED";

export type IpResolutionStrategy =
  | "rightmost_forwarded_for"
  | "cloudflare"
  | "direct";

export interface IpResolutionOptions {
  /** Custom trusted reverse-proxy IPv4/IPv6 literals or CIDRs. Defaults to RFC 1918 / loopback / link-local / CGNAT. */
  readonly trustedProxies?: readonly string[];
  /** Maximum number of trusted internal proxy hops peeled right-to-left from `X-Forwarded-For` (1–16, default 2). */
  readonly maxTrustedProxyHops?: number;
  /**
   * When `true` (e.g. custom Node.js HTTP server providing `req.socket.remoteAddress`), fail closed
   * to `"unknown"` whenever `directFallback` is missing or unparseable instead of trusting forwarding headers.
   * Defaults to `false` for Next.js Edge / Web Fetch API runtimes where TCP peer IP is unavailable.
   */
  readonly requireTrustedPeer?: boolean;
}

export interface EngineHealthMetrics {
  readonly storeEvictions: number;
  readonly storeExpiredEvictions: number;
  readonly storeCapacitySheds: number;
  readonly invalidPeerFallbacks: number;
  readonly duplicateSettlementsIgnored: number;
  readonly syncFailures: number;
  readonly invalidResponseSignatures: number;
}

export interface TierQuotaConfig {
  readonly capacity: number;
  readonly refillPerSecond: number;
}

export interface RouteQuotaRule {
  readonly name: string;
  readonly method?: string;
  readonly pathPrefix: string;
  readonly cost: number;
  readonly dedicatedBucket?: TierQuotaConfig;
}

export interface ResourceExtractionPattern {
  readonly category: string;
  /** Regex with at least 1 capturing group for the individual record ID */
  readonly pathRegex: RegExp;
}

export interface CompromisedSessionEvent {
  readonly timestamp: string;
  readonly actorId: string | null;
  readonly actorTier: ActorTier;
  readonly sessionFingerprint: string;
  readonly actorHash: string;
  readonly triggerReason: BlockReason;
  readonly sanitizedPath: string;
  readonly distinctResourcesAccessed: number;
  readonly matchedRule: string;
  readonly sessionRevoked: boolean;
}

export interface SecurityEvent {
  readonly timestamp: string;
  readonly type: SecurityEventType;
  readonly reason: BlockReason;
  readonly enforced: boolean;
  readonly actorHash: string;
  readonly method: string;
  readonly sanitizedPath: string;
  readonly strikeCount: number;
  readonly banDurationSeconds: number;
  readonly matchedRule: string;
}

export interface ShieldMetricsSnapshot {
  readonly enabled: boolean;
  readonly mode: ShieldMode;
  readonly startedAt: string;
  readonly capturedAt: string;
  readonly totalRequestsEvaluated: number;
  readonly totalThreatsFlagged: number;
  readonly totalRequestsBlocked: number;
  readonly countsByReason: Readonly<Record<Exclude<BlockReason, "NONE">, number>>;
  readonly recentEvents: readonly SecurityEvent[];
}

export interface ShieldDecision {
  readonly allowed: boolean;
  readonly wouldBlockInEnforce: boolean;
  readonly reason: BlockReason;
  readonly httpStatus: number;
  readonly retryAfterSeconds: number;
  readonly strikeCount: number;
  readonly matchedRule: string | null;
}

export interface QuotaDecision {
  readonly decision: ShieldDecision;
  readonly limitCapacity: number;
  readonly remainingTokens: number;
}

export interface NextShieldOptions {
  readonly enabled?: boolean;
  readonly mode?: ShieldMode;
  readonly ipStrategy?: IpResolutionStrategy;
  readonly trustedProxies?: readonly string[];
  readonly maxTrustedProxyHops?: number;
  readonly requireTrustedPeer?: boolean;
  readonly deferIpQuarantineToPostAuth?: boolean;
  readonly extractSessionFingerprint?: (request: Request) => string | null;
  readonly maxTrackedActors?: number;
  readonly safeExcludedPaths?: readonly string[];
  readonly privacySaltSeed?: string;
  readonly clock?: () => number;
  readonly onEvent?: (event: SecurityEvent) => void;
  readonly onSessionCompromised?: (event: CompromisedSessionEvent) => void;
  readonly honeypot?: {
    readonly enabled?: boolean;
    readonly banSeconds?: number;
    readonly httpStatus?: number;
    readonly extraPaths?: readonly string[];
    readonly extraPrefixes?: readonly string[];
  };
  readonly preAuthBurst?: {
    readonly enabled?: boolean;
    readonly maxRequests?: number;
    readonly windowSeconds?: number;
  };
  readonly autoQuarantine?: {
    readonly enabled?: boolean;
    readonly maxErrors?: number;
    readonly windowSeconds?: number;
    readonly baseBanSeconds?: number;
    readonly maxBanSeconds?: number;
  };
  readonly quotas?: {
    readonly enabled?: boolean;
    readonly trustedQuotaBehavior?: TrustedQuotaBehavior;
    readonly anonymous?: TierQuotaConfig;
    readonly standard?: TierQuotaConfig;
    readonly trusted?: TierQuotaConfig;
    readonly routes?: readonly RouteQuotaRule[];
  };
  readonly exfiltration?: {
    readonly enabled?: boolean;
    readonly windowSeconds?: number;
    readonly maxDistinctResources?: number;
    readonly revokedSessionRetentionSeconds?: number;
    readonly patterns?: readonly ResourceExtractionPattern[];
  };
  readonly browser?: {
    readonly blockOffensiveScanners?: boolean;
    readonly blockCrossSiteMutations?: boolean;
    readonly allowedCrossSiteOrigins?: readonly string[];
  };
}
