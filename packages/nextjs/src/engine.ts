import type {
  ActorTier,
  BlockReason,
  CompromisedSessionEvent,
  EngineHealthMetrics,
  IpResolutionOptions,
  IpResolutionStrategy,
  NextShieldOptions,
  QuotaDecision,
  ResourceExtractionPattern,
  RouteQuotaRule,
  SecurityEvent,
  SecurityEventType,
  ShieldDecision,
  ShieldMetricsSnapshot,
  ShieldMode,
  TierQuotaConfig,
  TrustedQuotaBehavior,
} from "./types.js";
import {
  PrivacyIpHasher,
  deriveFleetPrivacySeed,
  sanitizePathForTelemetry,
  sha256Prefix16Hex,
  sha256Prefix32Hex,
} from "./privacy.js";

export { deriveFleetPrivacySeed };

export interface RemoteActorQuarantineEntry {
  readonly actorHash: string;
  readonly expiresAtMillis: number;
  readonly banSeconds: number;
  readonly reason: string;
}

export interface ActiveTemporaryRouteRule {
  readonly id: string;
  readonly method: string;
  readonly normalizedPathPrefix: string;
  readonly maxRequests: number;
  readonly windowSeconds: number;
  readonly expiresAtMillis: number;
  readonly reason: string;
}

export interface SentinelActorQuarantineInput {
  readonly actorHash: string;
  readonly banSeconds: number;
  readonly expiresAtEpochSeconds?: number | null;
  readonly reason?: string;
}

export interface SentinelTemporaryRouteRuleInput {
  readonly id: string;
  readonly method?: string;
  readonly pathPrefix: string;
  readonly maxRequests: number;
  readonly windowSeconds: number;
  readonly expiresAtEpochSeconds?: number | null;
  readonly reason?: string;
}

/**
 * Returns `true` if the path is hard-protected from Sentinel dynamic route throttling
 * (root, health probes, Actuator, Next.js static bundles, webhooks, and Control Plane sync endpoints).
 */
export function isProtectedFromRouteThrottle(rawPath: string | null | undefined): boolean {
  if (!rawPath || !rawPath.trim()) return true;
  const clean = (rawPath.split("?")[0] ?? "").trim().toLowerCase();
  return (
    clean.length === 0 ||
    clean === "/" ||
    clean === "/health" ||
    clean.startsWith("/health/") ||
    clean === "/livez" ||
    clean === "/readyz" ||
    clean.startsWith("/actuator") ||
    clean.startsWith("/_next") ||
    clean.startsWith("/static/") ||
    clean === "/favicon.ico" ||
    clean.includes("/webhooks/") ||
    clean.startsWith("/api/v1/sync") ||
    clean.startsWith("/api/sync/")
  );
}

export const DEFAULT_HONEYPOT_EXACT_PATHS = [
  "/.env",
  "/.env.local",
  "/.env.prod",
  "/.env.production",
  "/.git/config",
  "/.git/head",
  "/wp-login.php",
  "/xmlrpc.php",
  "/phpmyadmin",
  "/pma",
  "/admin.php",
  "/config.php",
  "/phpinfo.php",
  "/actuator/env",
  "/actuator/heapdump",
  "/actuator/threaddump",
  "/server-status",
  "/debug/pprof",
  "/etc/passwd",
  "/etc/shadow",
  "/proc/self/environ",
] as const;

export const DEFAULT_HONEYPOT_PREFIXES = [
  "/.git/",
  "/wp-admin/",
  "/wp-includes/",
  "/phpmyadmin/",
  "/vendor/phpunit/",
  "/.aws/",
  "/.ssh/",
] as const;

export const DEFAULT_HONEYPOT_EXTENSIONS = [
  ".sql",
  ".bak",
  ".old",
  ".swp",
  ".pem",
  ".key",
  ".pkcs12",
] as const;

export const DEFAULT_SAFE_EXCLUDED_PATHS = [
  "/favicon.ico",
  "/robots.txt",
  "/sitemap.xml",
  "/manifest.webmanifest",
  "/sw.js",
  "/~offline",
] as const;

export const MAX_BEARER_HEADER_LENGTH = 8_192;

/**
 * Computes a non-reversible 128-bit (NIST SP 800-107 compliant) SHA-256 session token fingerprint
 * (`sfp_<32hex>`), byte-for-byte identical to Java's `PrivacyIpHasher.fingerprintToken`.
 */
export function fingerprintToken(rawToken: string | null | undefined): string | null {
  if (!rawToken) return null;
  const trimmed = rawToken.trim();
  if (!trimmed || trimmed.length > MAX_BEARER_HEADER_LENGTH) return null;
  return `sfp_${sha256Prefix32Hex(trimmed)}`;
}

/**
 * Extracts a 128-bit `sfp_<32hex>` session fingerprint from an `Authorization: Bearer <token>` header,
 * enforcing an 8 KiB length ceiling to prevent oversized header hashing DoS.
 */
export function extractBearerFingerprint(headers: Headers): string | null {
  const auth = headers.get("authorization");
  if (!auth || auth.length < 16 || auth.length > MAX_BEARER_HEADER_LENGTH) {
    return null;
  }
  if (auth.slice(0, 7).toLowerCase() !== "bearer ") {
    return null;
  }
  return fingerprintToken(auth.slice(7));
}

export const MAX_STORE_KEY_LENGTH = 256;
export const MAX_RAW_PATH_LENGTH = 4_096;
const MAX_EXPIRED_SCAN_BUDGET = 512;

export function boundStoreKey(rawKey: string): string {
  if (rawKey.length <= MAX_STORE_KEY_LENGTH) return rawKey;
  return `${rawKey.slice(0, 208)}#${sha256Prefix16Hex(rawKey)}`;
}

interface ExpiringEntry<V> {
  value: V;
  expiresAt: number;
}

export class BoundedTtlStore<V> {
  private readonly map = new Map<string, ExpiringEntry<V>>();
  private readonly maxEntries: number;
  private expiredEvictionCount = 0;
  private capacityShedCount = 0;

  constructor(maxEntries: number) {
    this.maxEntries = Math.max(128, maxEntries);
  }

  get(key: string, nowMillis: number): V | undefined {
    const safeKey = boundStoreKey(key);
    const entry = this.map.get(safeKey);
    if (!entry) return undefined;
    if (entry.expiresAt <= nowMillis) {
      this.map.delete(safeKey);
      this.expiredEvictionCount += 1;
      return undefined;
    }
    return entry.value;
  }

  set(key: string, value: V, expiresAt: number, nowMillis: number): void {
    const safeKey = boundStoreKey(key);
    if (this.map.has(safeKey)) {
      this.map.delete(safeKey);
    } else if (this.map.size >= this.maxEntries) {
      this.evictToCapacity(nowMillis);
    }
    this.map.set(safeKey, { value, expiresAt });
  }

  delete(key: string): void {
    this.map.delete(boundStoreKey(key));
  }

  size(): number {
    return this.map.size;
  }

  capacity(): number {
    return this.maxEntries;
  }

  expiredEvictions(): number {
    return this.expiredEvictionCount;
  }

  capacityShedEvictions(): number {
    return this.capacityShedCount;
  }

  totalEvictions(): number {
    return this.expiredEvictionCount + this.capacityShedCount;
  }

  private evictToCapacity(nowMillis: number): void {
    let scanned = 0;
    for (const [k, entry] of this.map) {
      if (entry.expiresAt <= nowMillis) {
        this.map.delete(k);
        this.expiredEvictionCount += 1;
      }
      scanned += 1;
      if (scanned >= MAX_EXPIRED_SCAN_BUDGET && this.map.size < this.maxEntries) {
        return;
      }
      if (scanned >= MAX_EXPIRED_SCAN_BUDGET * 2) {
        break;
      }
    }
    if (this.map.size < this.maxEntries) return;
    const toShed = Math.min(256, Math.max(1, Math.floor(this.maxEntries * 0.1)));
    let removed = 0;
    for (const k of this.map.keys()) {
      this.map.delete(k);
      this.capacityShedCount += 1;
      removed += 1;
      if (removed >= toShed) break;
    }
  }
}

interface WindowState {
  windowId: number;
  previousCount: number;
  currentCount: number;
}

export class SlidingWindowCounter {
  private readonly store: BoundedTtlStore<WindowState>;
  private readonly windowMillis: number;

  constructor(windowSeconds: number, maxTrackedActors: number) {
    this.windowMillis = Math.max(1, windowSeconds) * 1000;
    this.store = new BoundedTtlStore(maxTrackedActors);
  }

  tryAcquire(key: string, limit: number, cost: number, nowMillis: number): {
    allowed: boolean;
    estimatedCount: number;
    retryAfterSeconds: number;
  } {
    const effectiveCost = Math.max(1, cost);
    const currentWindowId = Math.floor(nowMillis / this.windowMillis);
    const elapsedFraction = (nowMillis % this.windowMillis) / this.windowMillis;
    const previousWeight = 1 - elapsedFraction;

    const existing = this.store.get(key, nowMillis);
    let prev = 0;
    let curr = 0;
    if (existing) {
      if (existing.windowId === currentWindowId) {
        prev = existing.previousCount;
        curr = existing.currentCount;
      } else if (existing.windowId === currentWindowId - 1) {
        prev = existing.currentCount;
        curr = 0;
      }
    }

    const estimatedAfter = prev * previousWeight + curr + effectiveCost;
    if (estimatedAfter > limit) {
      const remainingMs = this.windowMillis - (nowMillis % this.windowMillis);
      const retryAfterSeconds = Math.max(1, Math.ceil(remainingMs / 1000));
      return { allowed: false, estimatedCount: estimatedAfter, retryAfterSeconds };
    }

    this.store.set(
      key,
      { windowId: currentWindowId, previousCount: prev, currentCount: curr + effectiveCost },
      nowMillis + 2 * this.windowMillis,
      nowMillis,
    );
    return { allowed: true, estimatedCount: estimatedAfter, retryAfterSeconds: 0 };
  }

  recordAndEstimate(key: string, nowMillis: number): number {
    const currentWindowId = Math.floor(nowMillis / this.windowMillis);
    const elapsedFraction = (nowMillis % this.windowMillis) / this.windowMillis;
    const previousWeight = 1 - elapsedFraction;

    const existing = this.store.get(key, nowMillis);
    let prev = 0;
    let curr = 0;
    if (existing) {
      if (existing.windowId === currentWindowId) {
        prev = existing.previousCount;
        curr = existing.currentCount;
      } else if (existing.windowId === currentWindowId - 1) {
        prev = existing.currentCount;
        curr = 0;
      }
    }
    const nextCurr = curr + 1;
    this.store.set(
      key,
      { windowId: currentWindowId, previousCount: prev, currentCount: nextCurr },
      nowMillis + 2 * this.windowMillis,
      nowMillis,
    );
    return Math.ceil(prev * previousWeight + nextCurr);
  }

  reset(key: string): void {
    this.store.delete(key);
  }

  expiredEvictions(): number {
    return this.store.expiredEvictions();
  }

  capacityShedEvictions(): number {
    return this.store.capacityShedEvictions();
  }
}

interface BucketState {
  tokens: number;
  lastRefillMillis: number;
}

export class TokenBucketStore {
  private readonly store: BoundedTtlStore<BucketState>;

  constructor(maxTrackedBuckets: number) {
    this.store = new BoundedTtlStore(maxTrackedBuckets);
  }

  tryConsume(
    bucketKey: string,
    capacity: number,
    refillPerSecond: number,
    cost: number,
    nowMillis: number,
  ): {
    allowed: boolean;
    remainingTokens: number;
    limitCapacity: number;
    retryAfterSeconds: number;
  } {
    const effectiveCapacity = Math.max(1, capacity);
    const effectiveRefill = Math.max(0.001, refillPerSecond);
    const effectiveCost = Math.max(1, Math.min(cost, effectiveCapacity));
    const fullRecoveryMillis = Math.max(
      60_000,
      Math.ceil((effectiveCapacity / effectiveRefill) * 1500),
    );

    const existing = this.store.get(bucketKey, nowMillis);
    let available = effectiveCapacity;
    if (existing) {
      const elapsedSec = Math.max(0, (nowMillis - existing.lastRefillMillis) / 1000);
      available = Math.min(effectiveCapacity, existing.tokens + elapsedSec * effectiveRefill);
    }

    if (available < effectiveCost) {
      const deficit = effectiveCost - available;
      const retryAfterSeconds = Math.max(1, Math.ceil(deficit / effectiveRefill));
      this.store.set(
        bucketKey,
        { tokens: available, lastRefillMillis: nowMillis },
        nowMillis + fullRecoveryMillis,
        nowMillis,
      );
      return {
        allowed: false,
        remainingTokens: Math.floor(Math.max(0, available)),
        limitCapacity: effectiveCapacity,
        retryAfterSeconds,
      };
    }

    const nextTokens = available - effectiveCost;
    this.store.set(
      bucketKey,
      { tokens: nextTokens, lastRefillMillis: nowMillis },
      nowMillis + fullRecoveryMillis,
      nowMillis,
    );
    return {
      allowed: true,
      remainingTokens: Math.floor(nextTokens),
      limitCapacity: effectiveCapacity,
      retryAfterSeconds: 0,
    };
  }

  expiredEvictions(): number {
    return this.store.expiredEvictions();
  }

  capacityShedEvictions(): number {
    return this.store.capacityShedEvictions();
  }
}

interface DistinctWindowSet {
  windowId: number;
  previousIds: ReadonlySet<string>;
  currentIds: Set<string>;
}

export class DistinctResourceTracker {
  private readonly store: BoundedTtlStore<DistinctWindowSet>;
  private readonly windowMillis: number;
  private readonly hardCap: number;

  constructor(windowSeconds: number, maxDistinctThreshold: number, maxTrackedActors: number) {
    this.windowMillis = Math.max(5, windowSeconds) * 1000;
    this.hardCap = Math.max(10, maxDistinctThreshold * 2);
    this.store = new BoundedTtlStore(maxTrackedActors);
  }

  recordAccessAndCountDistinct(actorKey: string, resourceKey: string, nowMillis: number): number {
    const currentWindowId = Math.floor(nowMillis / this.windowMillis);
    const safeResourceKey = boundStoreKey(resourceKey);
    const existing = this.store.get(actorKey, nowMillis);
    let prev: ReadonlySet<string>;
    let curr: Set<string>;
    if (existing && existing.windowId === currentWindowId) {
      prev = existing.previousIds;
      curr = existing.currentIds;
    } else if (existing && existing.windowId === currentWindowId - 1) {
      prev = existing.currentIds;
      curr = new Set<string>();
    } else {
      prev = new Set<string>();
      curr = new Set<string>();
    }
    if (curr.size < this.hardCap) {
      curr.add(safeResourceKey);
    }
    let unionSize = curr.size;
    for (const item of prev) {
      if (!curr.has(item)) unionSize += 1;
    }

    this.store.set(
      actorKey,
      { windowId: currentWindowId, previousIds: prev, currentIds: curr },
      nowMillis + 2 * this.windowMillis,
      nowMillis,
    );
    return unionSize;
  }

  reset(actorKey: string): void {
    this.store.delete(actorKey);
  }

  expiredEvictions(): number {
    return this.store.expiredEvictions();
  }

  capacityShedEvictions(): number {
    return this.store.capacityShedEvictions();
  }
}

function percentDecodeSafe(input: string): string | null {
  if (!input.includes("%")) return input;
  let out = "";
  for (let i = 0; i < input.length; i++) {
    const c = input[i]!;
    if (c === "%") {
      if (i + 2 >= input.length) return null;
      const hex = input.slice(i + 1, i + 3);
      if (!/^[0-9a-fA-F]{2}$/.test(hex)) return null;
      out += String.fromCharCode(Number.parseInt(hex, 16));
      i += 2;
    } else {
      out += c;
    }
  }
  return out;
}

function collapseSlashes(path: string): string {
  const withLeading = path.startsWith("/") ? path : `/${path}`;
  return withLeading.replace(/\/{2,}/g, "/");
}

export const DEFAULT_TRUSTED_PROXY_CIDRS = [
  "127.0.0.0/8",
  "10.0.0.0/8",
  "172.16.0.0/12",
  "192.168.0.0/16",
  "169.254.0.0/16",
  "100.64.0.0/10",
  "::1/128",
  "fc00::/7",
  "fe80::/10",
] as const;

export const CLOUDFLARE_PROXY_CIDRS = [
  "173.245.48.0/20",
  "103.21.244.0/22",
  "103.22.200.0/22",
  "103.31.4.0/22",
  "141.101.64.0/18",
  "108.162.192.0/18",
  "190.93.240.0/20",
  "188.114.96.0/20",
  "197.234.240.0/22",
  "198.41.128.0/17",
  "162.158.0.0/15",
  "104.16.0.0/13",
  "104.24.0.0/14",
  "172.64.0.0/13",
  "131.0.72.0/22",
  "2400:cb00::/32",
  "2606:4700::/32",
  "2803:f800::/32",
  "2405:b500::/32",
  "2405:8100::/32",
  "2a06:98c0::/29",
  "2c0f:f248::/32",
] as const;

interface ParsedIp {
  readonly bytes: Uint8Array;
  readonly canonical: string;
}

interface CidrBlock {
  readonly networkBytes: Uint8Array;
  readonly prefixBits: number;
}

function isValidPortStr(port: string): boolean {
  if (!port || port.length > 5 || !/^\d+$/.test(port)) return false;
  const n = Number.parseInt(port, 10);
  return n >= 1 && n <= 65_535;
}

function parseIpv4Bytes(s: string): Uint8Array | null {
  if (s.length < 7 || s.length > 15) return null;
  const parts = s.split(".");
  if (parts.length !== 4) return null;
  const out = new Uint8Array(4);
  for (let i = 0; i < 4; i++) {
    const p = parts[i]!;
    if (!p || p.length > 3 || !/^\d+$/.test(p)) return null;
    if (p.length > 1 && p.startsWith("0")) return null;
    const n = Number.parseInt(p, 10);
    if (n < 0 || n > 255) return null;
    out[i] = n;
  }
  return out;
}

function parseIpv6Side(part: string, allowTrailingIpv4: boolean): number[] | null {
  if (!part) return [];
  const tokens = part.split(":");
  const groups: number[] = [];
  for (let i = 0; i < tokens.length; i++) {
    const tok = tokens[i]!;
    if (!tok) return null;
    if (allowTrailingIpv4 && i === tokens.length - 1 && tok.includes(".")) {
      const v4 = parseIpv4Bytes(tok);
      if (!v4) return null;
      groups.push(((v4[0]! << 8) | v4[1]!) >>> 0);
      groups.push(((v4[2]! << 8) | v4[3]!) >>> 0);
      continue;
    }
    if (tok.length > 4 || !/^[0-9a-fA-F]{1,4}$/.test(tok)) return null;
    groups.push(Number.parseInt(tok, 16));
  }
  return groups;
}

function parseIpv6Bytes(s: string): Uint8Array | null {
  if (s.length < 2 || s.includes(":::")) return null;
  const dc = s.indexOf("::");
  if (dc >= 0 && s.indexOf("::", dc + 2) >= 0) return null;
  const leftPart = dc >= 0 ? s.slice(0, dc) : s;
  const rightPart = dc >= 0 ? s.slice(dc + 2) : "";
  if (dc < 0 && (s.startsWith(":") || s.endsWith(":"))) return null;
  if (dc >= 0 && (leftPart.startsWith(":") || rightPart.endsWith(":"))) return null;

  const left = parseIpv6Side(leftPart, rightPart.length === 0 && dc < 0);
  if (!left) return null;
  const right = dc >= 0 ? parseIpv6Side(rightPart, true) : [];
  if (!right) return null;

  const total = left.length + right.length;
  if (dc >= 0 ? total >= 8 : total !== 8) return null;

  const out = new Uint8Array(16);
  let pos = 0;
  for (const g of left) {
    out[pos++] = (g >>> 8) & 0xff;
    out[pos++] = g & 0xff;
  }
  pos += (8 - total) * 2;
  for (const g of right) {
    out[pos++] = (g >>> 8) & 0xff;
    out[pos++] = g & 0xff;
  }
  return out;
}

function parseLiteralIp(raw: string | null | undefined): ParsedIp | null {
  if (!raw) return null;
  let s = raw.trim();
  if (!s || s.length > 80) return null;

  if (s.startsWith("[")) {
    const close = s.indexOf("]");
    if (close <= 1) return null;
    if (close + 1 < s.length) {
      if (s[close + 1] !== ":" || !isValidPortStr(s.slice(close + 2))) return null;
    }
    s = s.slice(1, close);
  }

  const pct = s.indexOf("%");
  if (pct >= 0) {
    if (pct === 0) return null;
    s = s.slice(0, pct);
  }

  const firstColon = s.indexOf(":");
  if (firstColon < 0) {
    const v4 = parseIpv4Bytes(s);
    return v4 ? { bytes: v4, canonical: `${v4[0]}.${v4[1]}.${v4[2]}.${v4[3]}` } : null;
  }

  const secondColon = s.indexOf(":", firstColon + 1);
  if (secondColon < 0 && s.includes(".")) {
    const host = s.slice(0, firstColon);
    const port = s.slice(firstColon + 1);
    if (!isValidPortStr(port)) return null;
    const v4 = parseIpv4Bytes(host);
    return v4 ? { bytes: v4, canonical: `${v4[0]}.${v4[1]}.${v4[2]}.${v4[3]}` } : null;
  }

  const v6 = parseIpv6Bytes(s);
  if (!v6) return null;
  let mappedV4 = v6[10] === 0xff && v6[11] === 0xff;
  for (let i = 0; i < 10 && mappedV4; i++) {
    if (v6[i] !== 0) mappedV4 = false;
  }
  if (mappedV4) {
    const v4 = v6.slice(12, 16);
    return { bytes: v4, canonical: `${v4[0]}.${v4[1]}.${v4[2]}.${v4[3]}` };
  }
  return { bytes: v6, canonical: formatIpv6Canonical(v6) };
}

/**
 * Serializes a 16-byte IPv6 address into canonical RFC 5952 §4 text form:
 * lowercase hex, leading zeros suppressed per group, and the leftmost longest
 * contiguous run of >= 2 zero 16-bit groups compressed to `::`.
 */
function formatIpv6Canonical(bytes: Uint8Array): string {
  const groups = new Array<number>(8);
  for (let i = 0; i < 8; i++) {
    groups[i] = ((bytes[i * 2]! & 0xff) << 8) | (bytes[i * 2 + 1]! & 0xff);
  }

  let bestStart = -1;
  let bestLen = 0;
  let runStart = -1;
  let runLen = 0;
  for (let i = 0; i < 8; i++) {
    if (groups[i] === 0) {
      if (runStart < 0) {
        runStart = i;
        runLen = 1;
      } else {
        runLen += 1;
      }
      if (runLen > bestLen) {
        bestStart = runStart;
        bestLen = runLen;
      }
    } else {
      runStart = -1;
      runLen = 0;
    }
  }
  if (bestLen < 2) {
    bestStart = -1;
    bestLen = 0;
  }

  let out = "";
  let i = 0;
  while (i < 8) {
    if (i === bestStart) {
      out += "::";
      i += bestLen;
      continue;
    }
    if (i > 0 && i !== bestStart + bestLen) {
      out += ":";
    }
    out += groups[i]!.toString(16);
    i += 1;
  }
  return out;
}

function compileCidrs(specs: readonly string[]): readonly CidrBlock[] {
  const out: CidrBlock[] = [];
  for (const raw of specs) {
    const trimmed = raw?.trim();
    if (!trimmed) continue;
    const slash = trimmed.indexOf("/");
    const ipPart = slash >= 0 ? trimmed.slice(0, slash) : trimmed;
    const parsed = parseLiteralIp(ipPart);
    if (!parsed) continue;
    const maxBits = parsed.bytes.length * 8;
    let prefix = maxBits;
    if (slash >= 0) {
      const pStr = trimmed.slice(slash + 1).trim();
      if (!/^\d{1,3}$/.test(pStr)) continue;
      prefix = Number.parseInt(pStr, 10);
      if (prefix < 0 || prefix > maxBits) continue;
    }
    out.push({ networkBytes: parsed.bytes, prefixBits: prefix });
  }
  return out;
}

function matchesCidrBlocks(candidate: Uint8Array, blocks: readonly CidrBlock[]): boolean {
  for (const b of blocks) {
    if (candidate.length !== b.networkBytes.length) continue;
    const fullBytes = Math.floor(b.prefixBits / 8);
    const remBits = b.prefixBits % 8;
    let ok = true;
    for (let i = 0; i < fullBytes; i++) {
      if (candidate[i] !== b.networkBytes[i]) {
        ok = false;
        break;
      }
    }
    if (ok && remBits > 0) {
      const mask = (0xff << (8 - remBits)) & 0xff;
      ok = (candidate[fullBytes]! & mask) === (b.networkBytes[fullBytes]! & mask);
    }
    if (ok) return true;
  }
  return false;
}

const DEFAULT_TRUSTED_BLOCKS = compileCidrs(DEFAULT_TRUSTED_PROXY_CIDRS);
const CLOUDFLARE_BLOCKS = compileCidrs(CLOUDFLARE_PROXY_CIDRS);

/**
 * Strictly validates, strips ephemeral `:port` / brackets / zone IDs, and canonicalizes IPv4/IPv6 literals
 * (including `::ffff:a.b.c.d` -> `a.b.c.d`). Returns `null` on invalid syntax.
 */
export function normalizeIpLiteral(raw: string | null | undefined): string | null {
  return parseLiteralIp(raw)?.canonical ?? null;
}

let globalInvalidPeerFallbackCount = 0;

export function invalidPeerFallbackCount(): number {
  return globalInvalidPeerFallbackCount;
}

export function resolveTrustedClientIp(
  headers: Headers,
  strategy: IpResolutionStrategy = "rightmost_forwarded_for",
  directFallback?: string | null,
  options?: IpResolutionOptions,
): string {
  const hasExplicitPeer = typeof directFallback === "string" && directFallback.trim().length > 0;
  const parsedPeer = parseLiteralIp(directFallback);
  if (strategy === "direct") {
    if (!parsedPeer) {
      globalInvalidPeerFallbackCount += 1;
      return "unknown";
    }
    return parsedPeer.canonical;
  }

  // Fail-closed when a direct peer IP was provided (or required) but is unparseable / missing.
  if ((hasExplicitPeer && !parsedPeer) || (options?.requireTrustedPeer && !parsedPeer)) {
    globalInvalidPeerFallbackCount += 1;
    return "unknown";
  }

  const maxHops = Math.max(1, Math.min(16, Math.trunc(options?.maxTrustedProxyHops ?? 2)));
  const trustedBlocks =
    options?.trustedProxies && options.trustedProxies.length > 0
      ? compileCidrs(options.trustedProxies)
      : DEFAULT_TRUSTED_BLOCKS;

  const isTrusted = (bytes: Uint8Array): boolean =>
    matchesCidrBlocks(bytes, trustedBlocks) ||
    (strategy === "cloudflare" && matchesCidrBlocks(bytes, CLOUDFLARE_BLOCKS));

  // Peer Trust Gate: ignore spoofable forwarding headers if direct TCP peer is an untrusted public IP
  if (parsedPeer && !isTrusted(parsedPeer.bytes)) {
    return parsedPeer.canonical;
  }

  if (strategy === "cloudflare") {
    const cf = parseLiteralIp(headers.get("cf-connecting-ip"));
    if (cf) return cf.canonical;
  }

  const xff = headers.get("x-forwarded-for");
  if (xff && xff.length <= 2_048) {
    const hops = xff.split(",");
    let skipped = 0;
    let lastValidTrusted: string | null = null;
    for (let i = hops.length - 1; i >= 0; i--) {
      const candidate = parseLiteralIp(hops[i]);
      if (!candidate) break;
      if (skipped < maxHops && isTrusted(candidate.bytes)) {
        lastValidTrusted = candidate.canonical;
        skipped += 1;
        continue;
      }
      return candidate.canonical;
    }
    if (lastValidTrusted) return lastValidTrusted;
  }

  return parsedPeer?.canonical ?? "unknown";
}

const ALLOW_DECISION: ShieldDecision = {
  allowed: true,
  wouldBlockInEnforce: false,
  reason: "NONE",
  httpStatus: 200,
  retryAfterSeconds: 0,
  strikeCount: 0,
  matchedRule: null,
};

interface QuarantineEntry {
  reason: BlockReason;
  untilMillis: number;
  strikeCount: number;
  lastBanSeconds: number;
  matchedRule: string;
}

interface RevokedSessionEntry {
  triggerReason: BlockReason;
  untilMillis: number;
  matchedRule: string;
}

const STRIKE_RETENTION_MS = 24 * 3600 * 1000;

export class ShieldEngine {
  private readonly enabled: boolean;
  private mode: ShieldMode;
  private underAttackLockdown = false;
  private readonly allowlistedIpSet = new Set<string>();
  private readonly clock: () => number;
  private readonly onEvent?: (event: SecurityEvent) => void;
  private readonly onSessionCompromised?: (event: CompromisedSessionEvent) => void;
  private readonly hasher: PrivacyIpHasher;
  private readonly startedAtIso: string;

  private readonly honeypotEnabled: boolean;
  private readonly honeypotBanSeconds: number;
  private readonly honeypotHttpStatus: number;
  private readonly exactTraps: ReadonlySet<string>;
  private readonly prefixTraps: readonly string[];
  private readonly extTraps: readonly string[];
  private readonly safePaths: ReadonlySet<string>;

  private readonly preAuthBurstEnabled: boolean;
  private readonly preAuthBurstMax: number;
  private readonly preAuthBurstWindowSec: number;

  private readonly autoQuarantineEnabled: boolean;
  private readonly autoQuarantineMaxErrors: number;
  private readonly autoQuarantineWindowSec: number;
  private readonly autoQuarantineBaseBanSec: number;
  private readonly autoQuarantineMaxBanSec: number;

  private readonly costQuotasEnabled: boolean;
  private readonly trustedQuotaBehavior: TrustedQuotaBehavior;
  private readonly tierQuotas: Record<ActorTier, TierQuotaConfig>;
  private readonly routeRules: readonly RouteQuotaRule[];

  private readonly exfiltrationEnabled: boolean;
  private readonly exfiltrationWindowSec: number;
  private readonly exfiltrationMaxDistinct: number;
  private readonly revokedSessionRetentionSec: number;
  private readonly resourcePatterns: readonly ResourceExtractionPattern[];

  private readonly quarantines: BoundedTtlStore<QuarantineEntry>;
  private readonly revokedSessions: BoundedTtlStore<RevokedSessionEntry>;
  private readonly burstCounter: SlidingWindowCounter;
  private readonly errorCounter: SlidingWindowCounter;
  private readonly tokenBuckets: TokenBucketStore;
  private readonly distinctTracker: DistinctResourceTracker;
  private readonly actorHashIndex: BoundedTtlStore<string[]>;

  private totalEvaluated = 0;
  private totalFlagged = 0;
  private totalBlocked = 0;
  private readonly countsByReason: Record<Exclude<BlockReason, "NONE">, number> = {
    QUARANTINED: 0,
    HONEYPOT_TRAP: 0,
    PATH_TRAVERSAL: 0,
    PRE_AUTH_BURST: 0,
    ENUMERATION_THRESHOLD: 0,
    COST_QUOTA_EXCEEDED: 0,
    EXFILTRATION_VELOCITY_EXCEEDED: 0,
    SESSION_REVOKED: 0,
    TRUSTED_ANOMALY_OBSERVED: 0,
    FORM_BOT_DETECTED: 0,
    CROSS_SITE_MUTATION_BLOCKED: 0,
    OFFENSIVE_SCANNER_UA: 0,
    AI_PROMPT_INJECTION: 0,
    AI_WALLET_BUDGET_EXCEEDED: 0,
    BOLA_IDOR_ATTEMPT: 0,
    AI_OUTPUT_PII_REDACTED: 0,
    AI_RAG_INDIRECT_INJECTION: 0,
    AI_CANARY_LEAK: 0,
    SENTINEL_ROUTE_THROTTLE: 0,
  };
  private readonly recentEvents: SecurityEvent[] = [];
  private remoteActorQuarantines = new Map<string, RemoteActorQuarantineEntry>();
  private remoteTemporaryRouteRules: ActiveTemporaryRouteRule[] = [];
  private anomalySignalListener: (() => void) | null = null;

  constructor(options: NextShieldOptions = {}) {
    this.enabled = options.enabled ?? true;
    this.mode = options.mode ?? "enforce";
    this.clock = options.clock ?? (() => Date.now());
    this.onEvent = options.onEvent;
    this.onSessionCompromised = options.onSessionCompromised;
    this.hasher = new PrivacyIpHasher(options.privacySaltSeed);
    this.startedAtIso = new Date(this.clock()).toISOString();

    const maxActors = Math.max(256, options.maxTrackedActors ?? 50_000);

    this.honeypotEnabled = options.honeypot?.enabled ?? true;
    this.honeypotBanSeconds = Math.max(10, options.honeypot?.banSeconds ?? 86_400);
    this.honeypotHttpStatus = options.honeypot?.httpStatus ?? 403;

    const exact = new Set<string>(DEFAULT_HONEYPOT_EXACT_PATHS.map((p) => p.toLowerCase()));
    for (const extra of options.honeypot?.extraPaths ?? []) {
      const t = extra.trim().toLowerCase();
      if (t) exact.add(t.startsWith("/") ? t : `/${t}`);
    }
    this.exactTraps = exact;

    const prefixes = [...DEFAULT_HONEYPOT_PREFIXES.map((p) => p.toLowerCase())];
    for (const extra of options.honeypot?.extraPrefixes ?? []) {
      const t = extra.trim().toLowerCase();
      if (t) prefixes.push(t.startsWith("/") ? t : `/${t}`);
    }
    this.prefixTraps = prefixes;
    this.extTraps = [...DEFAULT_HONEYPOT_EXTENSIONS];

    const safe = new Set<string>(
      (options.safeExcludedPaths ?? DEFAULT_SAFE_EXCLUDED_PATHS).map((p) => p.toLowerCase()),
    );
    this.safePaths = safe;

    this.preAuthBurstEnabled = options.preAuthBurst?.enabled ?? true;
    this.preAuthBurstMax = Math.max(1, options.preAuthBurst?.maxRequests ?? 150);
    this.preAuthBurstWindowSec = Math.max(1, options.preAuthBurst?.windowSeconds ?? 10);

    this.autoQuarantineEnabled = options.autoQuarantine?.enabled ?? true;
    this.autoQuarantineMaxErrors = Math.max(2, options.autoQuarantine?.maxErrors ?? 25);
    this.autoQuarantineWindowSec = Math.max(1, options.autoQuarantine?.windowSeconds ?? 30);
    this.autoQuarantineBaseBanSec = Math.max(5, options.autoQuarantine?.baseBanSeconds ?? 900);
    this.autoQuarantineMaxBanSec = Math.max(
      this.autoQuarantineBaseBanSec,
      options.autoQuarantine?.maxBanSeconds ?? 86_400,
    );

    this.costQuotasEnabled = options.quotas?.enabled ?? true;
    this.trustedQuotaBehavior = options.quotas?.trustedQuotaBehavior ?? "revoke_session_and_alert";
    this.tierQuotas = {
      ANONYMOUS: options.quotas?.anonymous ?? { capacity: 60, refillPerSecond: 1.0 },
      STANDARD: options.quotas?.standard ?? { capacity: 150, refillPerSecond: 3.0 },
      TRUSTED: options.quotas?.trusted ?? { capacity: 4_000, refillPerSecond: 200.0 },
    };
    this.routeRules = options.quotas?.routes ?? [];

    this.exfiltrationEnabled = options.exfiltration?.enabled ?? true;
    this.exfiltrationWindowSec = Math.max(5, options.exfiltration?.windowSeconds ?? 60);
    this.exfiltrationMaxDistinct = Math.max(3, options.exfiltration?.maxDistinctResources ?? 30);
    this.revokedSessionRetentionSec = Math.max(
      300,
      options.exfiltration?.revokedSessionRetentionSeconds ?? 86_400,
    );
    this.resourcePatterns = options.exfiltration?.patterns ?? [];

    this.quarantines = new BoundedTtlStore(maxActors);
    this.revokedSessions = new BoundedTtlStore(maxActors);
    this.burstCounter = new SlidingWindowCounter(this.preAuthBurstWindowSec, maxActors);
    this.errorCounter = new SlidingWindowCounter(this.autoQuarantineWindowSec, maxActors);
    this.tokenBuckets = new TokenBucketStore(maxActors);
    this.distinctTracker = new DistinctResourceTracker(
      this.exfiltrationWindowSec,
      this.exfiltrationMaxDistinct,
      maxActors,
    );
    this.actorHashIndex = new BoundedTtlStore(maxActors);
  }

  evaluateRequest(
    method: string,
    rawPath: string,
    clientIp: string,
    deferIpQuarantineToPostAuth = false,
    sessionFingerprint: string | null = null,
  ): ShieldDecision {
    if (!this.enabled) return ALLOW_DECISION;
    const upperMethod = (method || "GET").toUpperCase();
    if (upperMethod === "OPTIONS") return ALLOW_DECISION;

    this.totalEvaluated += 1;
    const now = this.clock();
    const ipKey = `ip:${clientIp || "unknown"}`;

    if (sessionFingerprint) {
      const revoked = this.revokedSessions.get(sessionFingerprint, now);
      if (revoked && revoked.untilMillis > now) {
        const remaining = Math.max(1, Math.ceil((revoked.untilMillis - now) / 1000));
        return this.makeViolation("SESSION_REVOKED", 401, remaining, 1, revoked.matchedRule);
      }
    }

    if (!deferIpQuarantineToPostAuth && !this.isAllowlistedIp(clientIp)) {
      const active = this.quarantines.get(ipKey, now);
      if (active && active.untilMillis > now) {
        const remaining = Math.max(1, Math.ceil((active.untilMillis - now) / 1000));
        return this.makeViolation("QUARANTINED", 403, remaining, active.strikeCount, active.matchedRule);
      }
      const sentinelBan = this.findRemoteActorQuarantine(clientIp, null, now);
      if (sentinelBan) {
        const remaining = Math.max(1, Math.ceil((sentinelBan.expiresAtMillis - now) / 1000));
        return this.makeViolation("QUARANTINED", 403, remaining, 1, `sentinel:${sentinelBan.reason}`);
      }
    }

    const trap = this.inspectPath(rawPath);
    if (trap) {
      const ban = this.quarantineActor(
        ipKey,
        trap.reason,
        this.honeypotBanSeconds,
        this.honeypotBanSeconds,
        trap.rule,
        now,
      );
      if (sessionFingerprint) {
        this.revokeSessionOnce(
          sessionFingerprint,
          null,
          "ANONYMOUS",
          clientIp,
          rawPath,
          trap.reason,
          0,
          trap.rule,
          now,
        );
      }
      const decision = this.makeViolation(
        trap.reason,
        this.honeypotHttpStatus,
        ban.lastBanSeconds,
        ban.strikeCount,
        trap.rule,
      );
      this.emit(
        trap.reason === "PATH_TRAVERSAL" ? "PATH_TRAVERSAL_DETECTED" : "HONEYPOT_TRIGGERED",
        trap.reason,
        upperMethod,
        rawPath,
        clientIp,
        ban.strikeCount,
        ban.lastBanSeconds,
        trap.rule,
        now,
      );
      return decision;
    }

    if (this.isSafeExcluded(rawPath)) {
      return ALLOW_DECISION;
    }

    if (this.preAuthBurstEnabled && !this.isAllowlistedIp(clientIp)) {
      const effectiveBurstMax = this.underAttackLockdown
        ? Math.max(10, Math.floor(this.preAuthBurstMax / 4))
        : this.preAuthBurstMax;
      const burst = this.burstCounter.tryAcquire(ipKey, effectiveBurstMax, 1, now);
      if (!burst.allowed) {
        const rule = `pre-auth-burst:${effectiveBurstMax}/${this.preAuthBurstWindowSec}s`;
        const decision = this.makeViolation("PRE_AUTH_BURST", 429, burst.retryAfterSeconds, 1, rule);
        this.emit(
          "PRE_AUTH_BURST_EXCEEDED",
          "PRE_AUTH_BURST",
          upperMethod,
          rawPath,
          clientIp,
          1,
          burst.retryAfterSeconds,
          rule,
          now,
        );
        return decision;
      }
    }

    if (!deferIpQuarantineToPostAuth && !this.isAllowlistedIp(clientIp)) {
      const routeDecision = this.evaluateSentinelRouteRules(
        upperMethod,
        rawPath,
        clientIp,
        null,
        ipKey,
        now,
      );
      if (routeDecision) {
        return routeDecision;
      }
    }

    return ALLOW_DECISION;
  }

  evaluatePostAuthQuota(
    method: string,
    rawPath: string,
    clientIp: string,
    actorId: string | null,
    tier: ActorTier = actorId ? "STANDARD" : "ANONYMOUS",
    explicitCostOverride = 0,
    sessionFingerprint: string | null = null,
    explicitResourceKey: string | null = null,
  ): QuotaDecision {
    if (!this.enabled || (method || "GET").toUpperCase() === "OPTIONS") {
      return { decision: ALLOW_DECISION, limitCapacity: 0, remainingTokens: 0 };
    }

    const now = this.clock();
    const ipKey = `ip:${clientIp || "unknown"}`;
    const upperMethod = (method || "GET").toUpperCase();

    if (sessionFingerprint) {
      const revoked = this.revokedSessions.get(sessionFingerprint, now);
      if (revoked && revoked.untilMillis > now) {
        const remaining = Math.max(1, Math.ceil((revoked.untilMillis - now) / 1000));
        return {
          decision: this.makeViolation("SESSION_REVOKED", 401, remaining, 1, revoked.matchedRule),
          limitCapacity: 0,
          remainingTokens: 0,
        };
      }
    }

    if (tier !== "TRUSTED" && !this.isAllowlistedIp(clientIp)) {
      const activeIp = this.quarantines.get(ipKey, now);
      const activeUsr = actorId ? this.quarantines.get(`usr:${actorId}`, now) : undefined;
      const active =
        activeIp && activeIp.untilMillis > now
          ? activeIp
          : activeUsr && activeUsr.untilMillis > now
            ? activeUsr
            : undefined;
      if (active) {
        const remaining = Math.max(1, Math.ceil((active.untilMillis - now) / 1000));
        return {
          decision: this.makeViolation("QUARANTINED", 403, remaining, active.strikeCount, active.matchedRule),
          limitCapacity: 0,
          remainingTokens: 0,
        };
      }
      const sentinelBan = this.findRemoteActorQuarantine(clientIp, actorId, now);
      if (sentinelBan) {
        const remaining = Math.max(1, Math.ceil((sentinelBan.expiresAtMillis - now) / 1000));
        return {
          decision: this.makeViolation("QUARANTINED", 403, remaining, 1, `sentinel:${sentinelBan.reason}`),
          limitCapacity: 0,
          remainingTokens: 0,
        };
      }
    }

    if (this.isSafeExcluded(rawPath)) {
      return { decision: ALLOW_DECISION, limitCapacity: 0, remainingTokens: 0 };
    }

    const actorBaseKey = actorId ? `usr:${actorId}` : ipKey;

    if (tier !== "TRUSTED" && !this.isAllowlistedIp(clientIp)) {
      const sentinelRouteDecision = this.evaluateSentinelRouteRules(
        upperMethod,
        rawPath,
        clientIp,
        actorId,
        actorBaseKey,
        now,
      );
      if (sentinelRouteDecision) {
        return { decision: sentinelRouteDecision, limitCapacity: 0, remainingTokens: 0 };
      }
    }

    // Distinct-Resource Anti-Exfiltration DLP
    if (this.exfiltrationEnabled) {
      const resourceKey = explicitResourceKey?.trim().toLowerCase() || this.extractProtectedResourceKey(rawPath);
      if (resourceKey) {
        const dlpKey = sessionFingerprint ? `dlp:sess:${sessionFingerprint}` : `dlp:${actorBaseKey}`;
        const distinctCount = this.distinctTracker.recordAccessAndCountDistinct(dlpKey, resourceKey, now);
        if (distinctCount > this.exfiltrationMaxDistinct) {
          this.distinctTracker.reset(dlpKey);
          const rule = `dlp-distinct-resources:${distinctCount}/${this.exfiltrationWindowSec}s`;
          if (sessionFingerprint) {
            this.revokeSessionOnce(
              sessionFingerprint,
              actorId,
              tier,
              clientIp,
              rawPath,
              "EXFILTRATION_VELOCITY_EXCEEDED",
              distinctCount,
              rule,
              now,
            );
            const decision = this.makeViolation(
              "SESSION_REVOKED",
              401,
              this.revokedSessionRetentionSec,
              1,
              rule,
            );
            this.emit(
              "SESSION_COMPROMISED_REVOKED",
              "EXFILTRATION_VELOCITY_EXCEEDED",
              upperMethod,
              rawPath,
              actorId ? `${clientIp}|${actorId}` : clientIp,
              1,
              this.revokedSessionRetentionSec,
              rule,
              now,
            );
            return { decision, limitCapacity: 0, remainingTokens: 0 };
          }
          const ban = this.quarantineActor(
            actorBaseKey,
            "EXFILTRATION_VELOCITY_EXCEEDED",
            this.autoQuarantineBaseBanSec,
            this.autoQuarantineMaxBanSec,
            rule,
            now,
          );
          const decision = this.makeViolation(
            "EXFILTRATION_VELOCITY_EXCEEDED",
            403,
            ban.lastBanSeconds,
            ban.strikeCount,
            rule,
          );
          this.emit(
            "EXFILTRATION_DETECTED",
            "EXFILTRATION_VELOCITY_EXCEEDED",
            upperMethod,
            rawPath,
            actorId ? `${clientIp}|${actorId}` : clientIp,
            ban.strikeCount,
            ban.lastBanSeconds,
            rule,
            now,
          );
          return { decision, limitCapacity: 0, remainingTokens: 0 };
        }
      }
    }

    if (!this.costQuotasEnabled) {
      return { decision: ALLOW_DECISION, limitCapacity: 0, remainingTokens: 0 };
    }

    const matchedRoute = this.findRouteRule(upperMethod, rawPath);
    const cost = explicitCostOverride > 0 ? explicitCostOverride : (matchedRoute?.cost ?? 1);

    if (matchedRoute?.dedicatedBucket && tier !== "TRUSTED") {
      const dedicated = matchedRoute.dedicatedBucket;
      const res = this.tokenBuckets.tryConsume(
        `route:${matchedRoute.name}:${actorBaseKey}`,
        dedicated.capacity,
        dedicated.refillPerSecond,
        cost,
        now,
      );
      if (!res.allowed) {
        const rule = `dedicated-quota:${matchedRoute.name}(cost=${cost})`;
        const decision = this.makeViolation("COST_QUOTA_EXCEEDED", 429, res.retryAfterSeconds, 1, rule);
        this.emit(
          "COST_QUOTA_EXCEEDED",
          "COST_QUOTA_EXCEEDED",
          upperMethod,
          rawPath,
          actorId ? `${clientIp}|${actorId}` : clientIp,
          1,
          res.retryAfterSeconds,
          rule,
          now,
        );
        return { decision, limitCapacity: res.limitCapacity, remainingTokens: res.remainingTokens };
      }
    }

    const tierQuota = this.tierQuotas[tier];
    const bucketKey =
      tier === "TRUSTED" && sessionFingerprint
        ? `tier:TRUSTED:sess:${sessionFingerprint}`
        : `tier:${tier}:${actorBaseKey}`;
    const tierRes = this.tokenBuckets.tryConsume(
      bucketKey,
      tierQuota.capacity,
      tierQuota.refillPerSecond,
      cost,
      now,
    );

    if (!tierRes.allowed) {
      const rule = `tier-quota:${tier.toLowerCase()}:${matchedRoute?.name ?? "default"}(cost=${cost})`;
      if (tier === "TRUSTED") {
        if (this.trustedQuotaBehavior === "revoke_session_and_alert" && sessionFingerprint) {
          this.revokeSessionOnce(
            sessionFingerprint,
            actorId,
            tier,
            clientIp,
            rawPath,
            "COST_QUOTA_EXCEEDED",
            0,
            rule,
            now,
          );
          const decision = this.makeViolation(
            "SESSION_REVOKED",
            401,
            this.revokedSessionRetentionSec,
            1,
            rule,
          );
          this.emit(
            "SESSION_COMPROMISED_REVOKED",
            "COST_QUOTA_EXCEEDED",
            upperMethod,
            rawPath,
            actorId ? `${clientIp}|${actorId}` : clientIp,
            1,
            this.revokedSessionRetentionSec,
            rule,
            now,
          );
          return { decision, limitCapacity: 0, remainingTokens: 0 };
        }
        if (this.trustedQuotaBehavior === "alert_only") {
          this.recordMetrics("TRUSTED_ANOMALY_OBSERVED", false);
          this.emit(
            "TRUSTED_ACTOR_ANOMALY",
            "TRUSTED_ANOMALY_OBSERVED",
            upperMethod,
            rawPath,
            actorId ? `${clientIp}|${actorId}` : clientIp,
            1,
            tierRes.retryAfterSeconds,
            rule,
            now,
            false,
          );
          return { decision: ALLOW_DECISION, limitCapacity: tierRes.limitCapacity, remainingTokens: 0 };
        }
      }

      const decision = this.makeViolation("COST_QUOTA_EXCEEDED", 429, tierRes.retryAfterSeconds, 1, rule);
      this.emit(
        "COST_QUOTA_EXCEEDED",
        "COST_QUOTA_EXCEEDED",
        upperMethod,
        rawPath,
        actorId ? `${clientIp}|${actorId}` : clientIp,
        1,
        tierRes.retryAfterSeconds,
        rule,
        now,
      );
      return { decision, limitCapacity: tierRes.limitCapacity, remainingTokens: tierRes.remainingTokens };
    }

    return {
      decision: ALLOW_DECISION,
      limitCapacity: tierRes.limitCapacity,
      remainingTokens: tierRes.remainingTokens,
    };
  }

  recordResponseStatus(
    method: string,
    rawPath: string,
    clientIp: string,
    status: number,
    tier: ActorTier = "ANONYMOUS",
    actorId: string | null = null,
  ): void {
    if (!this.enabled || !this.autoQuarantineEnabled || tier === "TRUSTED") return;
    if (status !== 401 && status !== 403 && status !== 404) return;
    if (this.isSafeExcluded(rawPath)) return;

    const now = this.clock();
    const primaryKey = actorId ? `usr:${actorId}` : `ip:${clientIp || "unknown"}`;
    const count = this.errorCounter.recordAndEstimate(primaryKey, now);
    if (count >= this.autoQuarantineMaxErrors) {
      this.errorCounter.reset(primaryKey);
      const rule = `enumeration-errors:${count}/${this.autoQuarantineWindowSec}s`;
      const ban = this.quarantineActor(
        primaryKey,
        "ENUMERATION_THRESHOLD",
        this.autoQuarantineBaseBanSec,
        this.autoQuarantineMaxBanSec,
        rule,
        now,
      );
      if (actorId) {
        this.quarantineActor(
          `ip:${clientIp || "unknown"}`,
          "ENUMERATION_THRESHOLD",
          this.autoQuarantineBaseBanSec,
          this.autoQuarantineMaxBanSec,
          rule,
          now,
        );
      }
      this.recordMetrics("ENUMERATION_THRESHOLD", this.mode === "enforce");
      this.emit(
        "ENUMERATION_QUARANTINED",
        "ENUMERATION_THRESHOLD",
        (method || "GET").toUpperCase(),
        rawPath,
        actorId ? `${clientIp}|${actorId}` : clientIp,
        ban.strikeCount,
        ban.lastBanSeconds,
        rule,
        now,
      );
    }
  }

  pardonIp(clientIp: string): void {
    if (!clientIp?.trim()) return;
    const key = `ip:${clientIp.trim()}`;
    this.quarantines.delete(key);
    this.errorCounter.reset(key);
  }

  pardonByActorHash(actorHash: string): boolean {
    if (!actorHash?.trim()) return false;
    const trimmed = actorHash.trim().toLowerCase();
    const pardonedRemote = this.remoteActorQuarantines.delete(trimmed);
    const keys = this.actorHashIndex.get(trimmed, this.clock());
    if (!keys || keys.length === 0) return pardonedRemote;
    for (const k of keys) {
      this.quarantines.delete(k);
      this.errorCounter.reset(k);
    }
    this.actorHashIndex.delete(trimmed);
    return true;
  }

  adoptFleetPrivacySeedIfUnconfigured(derivedSeed?: string | null): boolean {
    return this.hasher.adoptFleetSeedIfUnconfigured(derivedSeed);
  }

  onAnomalySignal(listener: (() => void) | null): void {
    this.anomalySignalListener = listener;
  }

  syncSentinelDirectives(
    actorDirectives?: readonly SentinelActorQuarantineInput[] | null,
    routeDirectives?: readonly SentinelTemporaryRouteRuleInput[] | null,
  ): void {
    const now = this.clock();
    if (Array.isArray(actorDirectives)) {
      const nextMap = new Map<string, RemoteActorQuarantineEntry>();
      for (const d of actorDirectives) {
        if (!d?.actorHash || nextMap.size >= 256) continue;
        const hash = d.actorHash.trim().toLowerCase();
        if (!/^act_[0-9a-f]{16}$/.test(hash)) continue;
        const banSec = Math.max(60, Math.min(86_400, Math.trunc(Number(d.banSeconds) || 1800)));
        const expMillis =
          typeof d.expiresAtEpochSeconds === "number" && d.expiresAtEpochSeconds > 0
            ? d.expiresAtEpochSeconds * 1000
            : now + banSec * 1000;
        if (expMillis > now) {
          nextMap.set(hash, {
            actorHash: hash,
            expiresAtMillis: expMillis,
            banSeconds: banSec,
            reason: d.reason?.trim() || "sentinel-actor-quarantine",
          });
        }
      }
      this.remoteActorQuarantines = nextMap;
    }

    if (Array.isArray(routeDirectives)) {
      const nextRules: ActiveTemporaryRouteRule[] = [];
      for (const d of routeDirectives) {
        if (!d?.pathPrefix || nextRules.length >= 32) continue;
        const prefix = d.pathPrefix.trim();
        if (!prefix.startsWith("/") || isProtectedFromRouteThrottle(prefix)) continue;
        const maxReq = Math.max(2, Math.trunc(Number(d.maxRequests) || 30));
        const winSec = Math.max(10, Math.min(3_600, Math.trunc(Number(d.windowSeconds) || 60)));
        const expMillis =
          typeof d.expiresAtEpochSeconds === "number" && d.expiresAtEpochSeconds > 0
            ? d.expiresAtEpochSeconds * 1000
            : now + 1_800_000;
        if (expMillis > now) {
          nextRules.push({
            id: d.id?.trim() || `srr_${nextRules.length + 1}`,
            method: d.method?.trim().toUpperCase() || "*",
            normalizedPathPrefix: prefix.toLowerCase(),
            maxRequests: maxReq,
            windowSeconds: winSec,
            expiresAtMillis: expMillis,
            reason: d.reason?.trim() || "sentinel-route-throttle",
          });
        }
      }
      this.remoteTemporaryRouteRules = nextRules;
    }
  }

  activeSentinelActorQuarantines(): ReadonlyMap<string, RemoteActorQuarantineEntry> {
    return this.remoteActorQuarantines;
  }

  activeSentinelRouteRules(): readonly ActiveTemporaryRouteRule[] {
    return this.remoteTemporaryRouteRules;
  }

  currentMode(): ShieldMode {
    return this.mode;
  }

  setRuntimeMode(nextMode: ShieldMode): void {
    if (nextMode === "enforce" || nextMode === "observe") {
      this.mode = nextMode;
    }
  }

  isUnderAttackLockdown(): boolean {
    return this.underAttackLockdown;
  }

  setUnderAttackLockdown(active: boolean): void {
    this.underAttackLockdown = Boolean(active);
  }

  allowlistIp(clientIp: string): void {
    if (!clientIp?.trim()) return;
    const canonical = normalizeIpLiteral(clientIp) ?? clientIp.trim();
    this.allowlistedIpSet.add(canonical);
    this.pardonIp(canonical);
  }

  removeAllowlistedIp(clientIp: string): void {
    if (!clientIp?.trim()) return;
    const canonical = normalizeIpLiteral(clientIp) ?? clientIp.trim();
    this.allowlistedIpSet.delete(canonical);
  }

  allowlistedIps(): string[] {
    return [...this.allowlistedIpSet];
  }

  isAllowlistedIp(clientIp: string | null | undefined): boolean {
    if (!clientIp?.trim()) return false;
    const canonical = normalizeIpLiteral(clientIp) ?? clientIp.trim();
    return this.allowlistedIpSet.has(canonical);
  }

  storeExpiredEvictions(): number {
    return (
      this.quarantines.expiredEvictions() +
      this.revokedSessions.expiredEvictions() +
      this.burstCounter.expiredEvictions() +
      this.errorCounter.expiredEvictions() +
      this.tokenBuckets.expiredEvictions() +
      this.distinctTracker.expiredEvictions() +
      this.actorHashIndex.expiredEvictions()
    );
  }

  storeCapacitySheds(): number {
    return (
      this.quarantines.capacityShedEvictions() +
      this.revokedSessions.capacityShedEvictions() +
      this.burstCounter.capacityShedEvictions() +
      this.errorCounter.capacityShedEvictions() +
      this.tokenBuckets.capacityShedEvictions() +
      this.distinctTracker.capacityShedEvictions() +
      this.actorHashIndex.capacityShedEvictions()
    );
  }

  healthMetrics(): EngineHealthMetrics {
    const expired = this.storeExpiredEvictions();
    const sheds = this.storeCapacitySheds();
    return {
      storeEvictions: expired + sheds,
      storeExpiredEvictions: expired,
      storeCapacitySheds: sheds,
      invalidPeerFallbacks: globalInvalidPeerFallbackCount,
      duplicateSettlementsIgnored: 0,
      syncFailures: 0,
      invalidResponseSignatures: 0,
    };
  }

  manualQuarantineIp(clientIp: string, banSeconds = 3600, reasonLabel = "manual-ban"): void {
    if (!clientIp?.trim()) return;
    const trimmed = clientIp.trim();
    this.allowlistedIpSet.delete(trimmed);
    const effectiveSec = Math.max(60, banSeconds);
    const now = this.clock();
    const rule = `manual-ban:${reasonLabel.trim() || "operator"}`;
    this.quarantineActor(
      `ip:${trimmed}`,
      "QUARANTINED",
      effectiveSec,
      Math.max(effectiveSec, this.autoQuarantineMaxBanSec),
      rule,
      now,
    );
    this.emit("ENUMERATION_QUARANTINED", "QUARANTINED", "MANUAL_BAN", "/control-plane/block", trimmed, 1, effectiveSec, rule, now);
  }

  reportModuleViolation(
    method: string,
    rawPath: string,
    clientIp: string,
    actorId: string | null,
    tier: ActorTier,
    eventType: SecurityEventType,
    reason: Exclude<BlockReason, "NONE">,
    recommendedHttpStatus: number,
    retryOrBanSeconds: number,
    quarantineIp: boolean,
    matchedRule: string,
  ): ShieldDecision {
    if (!this.enabled) return ALLOW_DECISION;
    const now = this.clock();
    let strike = 1;
    let effectiveSec = Math.max(1, retryOrBanSeconds);
    if (quarantineIp && tier !== "TRUSTED") {
      const ban = this.quarantineActor(
        `ip:${clientIp || "unknown"}`,
        reason,
        effectiveSec,
        Math.max(effectiveSec, this.autoQuarantineMaxBanSec),
        matchedRule,
        now,
      );
      strike = ban.strikeCount;
      effectiveSec = ban.lastBanSeconds;
    }
    const decision = this.makeViolation(
      reason,
      recommendedHttpStatus,
      effectiveSec,
      strike,
      matchedRule,
    );
    this.emit(
      eventType,
      reason,
      (method || "GET").toUpperCase(),
      rawPath,
      actorId ? `${clientIp}|${actorId}` : clientIp,
      strike,
      effectiveSec,
      matchedRule,
      now,
    );
    return decision;
  }

  /**
   * Revokes a compromised session fingerprint in `RevokedSessionStore` (e.g. after repeated BOLA/IDOR probes)
   * and triggers `onSessionCompromised` in full parity with Java's `ShieldEngine.revokeSessionOnViolation`.
   */
  revokeSessionOnViolation(
    method: string,
    rawPath: string,
    clientIp: string,
    actorId: string | null,
    tier: ActorTier,
    sessionFingerprint: string,
    triggerReason: Exclude<BlockReason, "NONE">,
    distinctCount: number,
    matchedRule: string,
  ): ShieldDecision {
    if (!this.enabled) return ALLOW_DECISION;
    const now = this.clock();
    const fp = sessionFingerprint.trim();
    if (fp) {
      this.revokeSessionOnce(
        fp,
        actorId,
        tier,
        clientIp,
        rawPath,
        triggerReason,
        distinctCount,
        matchedRule,
        now,
      );
    }
    const decision = this.makeViolation(
      "SESSION_REVOKED",
      401,
      1,
      Math.max(1, distinctCount),
      matchedRule,
    );
    this.emit(
      "SESSION_COMPROMISED_REVOKED",
      "SESSION_REVOKED",
      (method || "GET").toUpperCase(),
      rawPath,
      actorId ? `${clientIp}|${actorId}` : clientIp,
      Math.max(1, distinctCount),
      0,
      matchedRule,
      now,
    );
    return decision;
  }

  snapshot(): ShieldMetricsSnapshot {
    return {
      enabled: this.enabled,
      mode: this.mode,
      startedAt: this.startedAtIso,
      capturedAt: new Date(this.clock()).toISOString(),
      totalRequestsEvaluated: this.totalEvaluated,
      totalThreatsFlagged: this.totalFlagged,
      totalRequestsBlocked: this.totalBlocked,
      countsByReason: { ...this.countsByReason },
      recentEvents: [...this.recentEvents],
    };
  }

  ringConfigStatus(): {
    readonly enabled: boolean;
    readonly honeypotEnabled: boolean;
    readonly preAuthBurstEnabled: boolean;
    readonly costQuotasEnabled: boolean;
    readonly exfiltrationEnabled: boolean;
    readonly dlpPatterns: readonly RegExp[];
    readonly quotaPrefixes: readonly string[];
  } {
    return {
      enabled: this.enabled,
      honeypotEnabled: this.honeypotEnabled,
      preAuthBurstEnabled: this.preAuthBurstEnabled,
      costQuotasEnabled: this.costQuotasEnabled,
      exfiltrationEnabled: this.exfiltrationEnabled,
      dlpPatterns: this.resourcePatterns.map((p) => p.pathRegex),
      quotaPrefixes: this.routeRules.map((r) => r.pathPrefix),
    };
  }

  extractProtectedResourceKey(rawPath: string): string | null {
    if (this.resourcePatterns.length === 0 || !rawPath || rawPath.length > MAX_RAW_PATH_LENGTH) {
      return null;
    }
    const cleanPath = rawPath.split("?")[0] ?? "/";
    for (const pattern of this.resourcePatterns) {
      const m = pattern.pathRegex.exec(cleanPath);
      if (m?.[1]?.trim()) {
        return boundStoreKey(`${pattern.category}:${m[1].trim().toLowerCase()}`);
      }
    }
    return null;
  }

  private revokeSessionOnce(
    sessionFingerprint: string,
    actorId: string | null,
    tier: ActorTier,
    clientIp: string,
    rawPath: string,
    triggerReason: BlockReason,
    distinctResourcesAccessed: number,
    rule: string,
    nowMillis: number,
  ): void {
    const existing = this.revokedSessions.get(sessionFingerprint, nowMillis);
    if (existing && existing.untilMillis > nowMillis) {
      return;
    }
    const untilMillis = nowMillis + this.revokedSessionRetentionSec * 1000;
    this.revokedSessions.set(
      sessionFingerprint,
      { triggerReason, untilMillis, matchedRule: rule },
      untilMillis,
      nowMillis,
    );
    if (this.onSessionCompromised) {
      const rawIdentity = actorId ? `${clientIp}|${actorId}` : clientIp;
      try {
        this.onSessionCompromised({
          timestamp: new Date(nowMillis).toISOString(),
          actorId,
          actorTier: tier,
          sessionFingerprint,
          actorHash: this.hasher.anonymize(rawIdentity, nowMillis),
          triggerReason,
          sanitizedPath: sanitizePathForTelemetry(rawPath),
          distinctResourcesAccessed,
          matchedRule: rule,
          sessionRevoked: this.mode === "enforce",
        });
      } catch {
        // Never crash request pipeline on alert handler error.
      }
    }
  }

  private findRemoteActorQuarantine(
    clientIp: string,
    actorId: string | null,
    nowMillis: number,
  ): RemoteActorQuarantineEntry | null {
    if (this.remoteActorQuarantines.size === 0 || !clientIp?.trim()) {
      return null;
    }
    const lookup = (hash: string): RemoteActorQuarantineEntry | null => {
      const entry = this.remoteActorQuarantines.get(hash);
      return entry && entry.expiresAtMillis > nowMillis ? entry : null;
    };
    const m1 = lookup(this.hasher.anonymize(clientIp, nowMillis));
    if (m1) return m1;
    const m2 = lookup(this.hasher.anonymizeForPreviousUtcDay(clientIp, nowMillis));
    if (m2) return m2;
    if (actorId?.trim()) {
      const composite = `${clientIp}|${actorId}`;
      const m3 = lookup(this.hasher.anonymize(composite, nowMillis));
      if (m3) return m3;
      return lookup(this.hasher.anonymizeForPreviousUtcDay(composite, nowMillis));
    }
    return null;
  }

  private evaluateSentinelRouteRules(
    upperMethod: string,
    rawPath: string,
    clientIp: string,
    actorId: string | null,
    actorBaseKey: string,
    nowMillis: number,
  ): ShieldDecision | null {
    if (this.remoteTemporaryRouteRules.length === 0 || isProtectedFromRouteThrottle(rawPath)) {
      return null;
    }
    const cleanPath = ((rawPath || "/").split("?")[0] ?? "/").toLowerCase();
    for (const rule of this.remoteTemporaryRouteRules) {
      if (rule.expiresAtMillis <= nowMillis) continue;
      if (rule.method !== "*" && rule.method !== upperMethod) continue;
      if (!cleanPath.startsWith(rule.normalizedPathPrefix)) continue;

      const refillPerSec = rule.maxRequests / rule.windowSeconds;
      const res = this.tokenBuckets.tryConsume(
        `sentinel-route:${rule.id}:${actorBaseKey}`,
        rule.maxRequests,
        refillPerSec,
        1,
        nowMillis,
      );
      if (!res.allowed) {
        const ruleLabel = `sentinel-route:${rule.id}(${rule.maxRequests}/${rule.windowSeconds}s)`;
        const decision = this.makeViolation(
          "SENTINEL_ROUTE_THROTTLE",
          429,
          res.retryAfterSeconds,
          1,
          ruleLabel,
        );
        this.emit(
          "SENTINEL_ROUTE_THROTTLED",
          "SENTINEL_ROUTE_THROTTLE",
          upperMethod,
          rawPath,
          actorId ? `${clientIp}|${actorId}` : clientIp,
          1,
          res.retryAfterSeconds,
          ruleLabel,
          nowMillis,
        );
        return decision;
      }
    }
    return null;
  }

  private findRouteRule(upperMethod: string, rawPath: string): RouteQuotaRule | undefined {
    const cleanPath = ((rawPath || "/").split("?")[0] ?? "/").toLowerCase();
    return this.routeRules.find((rule) => {
      if (rule.method && rule.method !== "*" && rule.method.toUpperCase() !== upperMethod) {
        return false;
      }
      const prefix = (rule.pathPrefix.startsWith("/") ? rule.pathPrefix : `/${rule.pathPrefix}`).toLowerCase();
      return cleanPath.startsWith(prefix);
    });
  }

  private inspectPath(rawPath: string): { reason: Exclude<BlockReason, "NONE">; rule: string } | null {
    if (!rawPath) return null;
    if (rawPath.length > MAX_RAW_PATH_LENGTH) {
      return { reason: "PATH_TRAVERSAL", rule: "excessive-path-length" };
    }
    const pathPart = rawPath.split("?")[0] ?? "/";
    const decodedOnce = percentDecodeSafe(pathPart);
    if (decodedOnce === null) {
      return { reason: "PATH_TRAVERSAL", rule: "malformed-percent-encoding" };
    }
    const decoded = percentDecodeSafe(decodedOnce);
    if (decoded === null) {
      return { reason: "PATH_TRAVERSAL", rule: "malformed-double-encoding" };
    }
    if (decoded.includes("\0") || decoded.includes("\\")) {
      return { reason: "PATH_TRAVERSAL", rule: "null-or-backslash-injection" };
    }

    const normalized = collapseSlashes(decoded).toLowerCase();
    const segments = normalized.split("/");
    if (segments.some((s) => s === ".." || s === ".;" || s === "..;")) {
      return { reason: "PATH_TRAVERSAL", rule: "dot-dot-traversal" };
    }

    if (!this.honeypotEnabled || this.safePaths.has(normalized)) {
      return null;
    }

    if (this.exactTraps.has(normalized)) {
      return { reason: "HONEYPOT_TRAP", rule: `honeypot-exact:${normalized}` };
    }
    for (const prefix of this.prefixTraps) {
      if (normalized.startsWith(prefix)) {
        return { reason: "HONEYPOT_TRAP", rule: `honeypot-prefix:${prefix}` };
      }
    }
    const lastSeg = segments[segments.length - 1] ?? "";
    for (const ext of this.extTraps) {
      if (lastSeg.endsWith(ext) && lastSeg.length > ext.length) {
        return { reason: "HONEYPOT_TRAP", rule: `honeypot-ext:${ext}` };
      }
    }
    return null;
  }

  private isSafeExcluded(rawPath: string): boolean {
    if (rawPath && rawPath.length > MAX_RAW_PATH_LENGTH) return false;
    const pathPart = (rawPath || "/").split("?")[0] ?? "/";
    return this.safePaths.has(collapseSlashes(pathPart).toLowerCase());
  }

  private quarantineActor(
    actorKey: string,
    reason: Exclude<BlockReason, "NONE">,
    baseBanSec: number,
    maxBanSec: number,
    rule: string,
    nowMillis: number,
  ): QuarantineEntry {
    const existing = this.quarantines.get(actorKey, nowMillis);
    const strikeCount = existing ? existing.strikeCount + 1 : 1;
    let escalated = baseBanSec;
    for (let i = 1; i < strikeCount && escalated < maxBanSec; i++) {
      escalated = Math.min(maxBanSec, escalated * 4);
    }
    const lastBanSeconds = Math.min(maxBanSec, escalated);
    const untilMillis = nowMillis + lastBanSeconds * 1000;
    const retentionUntil = Math.max(untilMillis, nowMillis + STRIKE_RETENTION_MS);

    const entry: QuarantineEntry = {
      reason,
      untilMillis,
      strikeCount,
      lastBanSeconds,
      matchedRule: rule,
    };
    this.quarantines.set(actorKey, entry, retentionUntil, nowMillis);
    return entry;
  }

  private makeViolation(
    reason: Exclude<BlockReason, "NONE">,
    httpStatus: number,
    retryAfterSeconds: number,
    strikeCount: number,
    matchedRule: string,
  ): ShieldDecision {
    const enforce = this.mode === "enforce";
    this.recordMetrics(reason, enforce);
    return {
      allowed: !enforce,
      wouldBlockInEnforce: true,
      reason,
      httpStatus,
      retryAfterSeconds: Math.max(1, retryAfterSeconds),
      strikeCount: Math.max(1, strikeCount),
      matchedRule,
    };
  }

  private recordMetrics(reason: Exclude<BlockReason, "NONE">, blocked: boolean): void {
    this.totalFlagged += 1;
    if (blocked) this.totalBlocked += 1;
    this.countsByReason[reason] += 1;
  }

  private emit(
    type: SecurityEventType,
    reason: BlockReason,
    method: string,
    rawPath: string,
    rawIdentity: string,
    strikeCount: number,
    banDurationSeconds: number,
    matchedRule: string,
    nowMillis: number,
    enforcedOverride?: boolean,
  ): void {
    const actorHash = this.hasher.anonymize(rawIdentity, nowMillis);
    const parts = rawIdentity.split("|");
    const assocKeys =
      parts.length > 1 && parts[1]
        ? [`ip:${parts[0]}`, `usr:${parts[1]}`]
        : [`ip:${parts[0] || "unknown"}`];
    this.actorHashIndex.set(actorHash, assocKeys, nowMillis + 86_400_000, nowMillis);

    const event: SecurityEvent = {
      timestamp: new Date(nowMillis).toISOString(),
      type,
      reason,
      enforced: enforcedOverride ?? (this.mode === "enforce"),
      actorHash,
      method,
      sanitizedPath: sanitizePathForTelemetry(rawPath),
      strikeCount,
      banDurationSeconds,
      matchedRule,
    };
    this.recentEvents.unshift(event);
    if (this.recentEvents.length > 100) {
      this.recentEvents.length = 100;
    }
    if (this.onEvent) {
      try {
        this.onEvent(event);
      } catch {
        // Never disrupt user traffic on telemetry callback failure.
      }
    }
    if (this.anomalySignalListener) {
      try {
        this.anomalySignalListener();
      } catch {
        // Fast-flush notification must never disrupt request threads.
      }
    }
  }
}
