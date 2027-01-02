/**
 * Pure TypeScript FIPS 180-4 SHA-256 (first 8 bytes hex) so actor anonymization works
 * identically across Node.js, Next.js Edge Runtime, and Cloudflare Workers with zero imports.
 */
const K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

function rotr(x: number, n: number): number {
  return (x >>> n) | (x << (32 - n));
}

function sha256WordsFromBytes(bytes: Uint8Array): Uint32Array {
  const bitLen = bytes.length * 8;
  const totalLen = (((bytes.length + 9 + 63) >> 6) << 6);
  const padded = new Uint8Array(totalLen);
  padded.set(bytes);
  padded[bytes.length] = 0x80;
  const view = new DataView(padded.buffer);
  view.setUint32(totalLen - 8, Math.floor(bitLen / 0x100000000), false);
  view.setUint32(totalLen - 4, bitLen >>> 0, false);

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;

  const w = new Uint32Array(64);
  for (let offset = 0; offset < totalLen; offset += 64) {
    for (let i = 0; i < 16; i++) {
      w[i] = view.getUint32(offset + i * 4, false);
    }
    for (let i = 16; i < 64; i++) {
      const s0 = rotr(w[i - 15]!, 7) ^ rotr(w[i - 15]!, 18) ^ (w[i - 15]! >>> 3);
      const s1 = rotr(w[i - 2]!, 17) ^ rotr(w[i - 2]!, 19) ^ (w[i - 2]! >>> 10);
      w[i] = (w[i - 16]! + s0 + w[i - 7]! + s1) >>> 0;
    }

    let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
    for (let i = 0; i < 64; i++) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + K[i]! + w[i]!) >>> 0;
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;

      h = g; g = f; f = e;
      e = (d + temp1) >>> 0;
      d = c; c = b; b = a;
      a = (temp1 + temp2) >>> 0;
    }

    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
    h5 = (h5 + f) >>> 0;
    h6 = (h6 + g) >>> 0;
    h7 = (h7 + h) >>> 0;
  }

  return new Uint32Array([h0, h1, h2, h3, h4, h5, h6, h7]);
}

function wordsToBytes(words: Uint32Array): Uint8Array {
  const out = new Uint8Array(32);
  const view = new DataView(out.buffer);
  for (let i = 0; i < 8; i++) {
    view.setUint32(i * 4, words[i]!, false);
  }
  return out;
}

function sha256Words(input: string): Uint32Array {
  return sha256WordsFromBytes(new TextEncoder().encode(input));
}

/**
 * Pure synchronous RFC 2104 HMAC-SHA256 (first 16 bytes = 32 hex chars),
 * byte-for-byte identical to Java's `Mac.getInstance("HmacSHA256")` 16-byte prefix.
 */
export function hmacSha256Prefix32Hex(keyBytes: Uint8Array, message: string): string {
  const blockKey = new Uint8Array(64);
  if (keyBytes.length > 64) {
    blockKey.set(wordsToBytes(sha256WordsFromBytes(keyBytes)));
  } else {
    blockKey.set(keyBytes);
  }

  const msgBytes = new TextEncoder().encode(message);
  const inner = new Uint8Array(64 + msgBytes.length);
  const outer = new Uint8Array(64 + 32);
  for (let i = 0; i < 64; i++) {
    inner[i] = blockKey[i]! ^ 0x36;
    outer[i] = blockKey[i]! ^ 0x5c;
  }
  inner.set(msgBytes, 64);
  outer.set(wordsToBytes(sha256WordsFromBytes(inner)), 64);

  const words = sha256WordsFromBytes(outer);
  return (
    words[0]!.toString(16).padStart(8, "0") +
    words[1]!.toString(16).padStart(8, "0") +
    words[2]!.toString(16).padStart(8, "0") +
    words[3]!.toString(16).padStart(8, "0")
  );
}

export function sha256Prefix16Hex(input: string): string {
  const words = sha256Words(input);
  return (
    words[0]!.toString(16).padStart(8, "0") +
    words[1]!.toString(16).padStart(8, "0")
  );
}

export function sha256Prefix32Hex(input: string): string {
  const words = sha256Words(input);
  return (
    words[0]!.toString(16).padStart(8, "0") +
    words[1]!.toString(16).padStart(8, "0") +
    words[2]!.toString(16).padStart(8, "0") +
    words[3]!.toString(16).padStart(8, "0")
  );
}

/**
 * Derives a deterministic 128-bit Zero-PII fleet privacy seed byte-for-byte identical
 * to Java's `PrivacyIpHasher.deriveFleetPrivacySeed(hmacSecret)`.
 */
export function deriveFleetPrivacySeed(hmacSecret?: string | null): string {
  if (!hmacSecret || !hmacSecret.trim()) {
    return "";
  }
  return sha256Prefix32Hex(`openshield-fleet-privacy-v1:${hmacSecret.trim()}`);
}

export class PrivacyIpHasher {
  private seed: string;
  private readonly explicitSeedConfigured: boolean;

  constructor(configuredSeed?: string) {
    if (configuredSeed && configuredSeed.trim()) {
      this.seed = configuredSeed.trim();
      this.explicitSeedConfigured = true;
    } else {
      this.seed = `${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 12)}`;
      this.explicitSeedConfigured = false;
    }
  }

  adoptFleetSeedIfUnconfigured(derivedSeed?: string | null): boolean {
    if (this.explicitSeedConfigured || !derivedSeed || !derivedSeed.trim()) {
      return false;
    }
    this.seed = derivedSeed.trim();
    return true;
  }

  anonymize(rawActor: string, nowMillis: number): string {
    if (!rawActor || !rawActor.trim()) {
      return "act_unknown";
    }
    const utcDay = new Date(nowMillis).toISOString().slice(0, 10);
    return `act_${sha256Prefix16Hex(`${this.seed}:${utcDay}:${rawActor.trim()}`)}`;
  }

  /**
   * Computes yesterday's UTC pseudonymized actor hash solely for matching active Sentinel
   * quarantines across the 00:00 UTC daily salt rollover boundary. Never emitted in telemetry.
   */
  anonymizeForPreviousUtcDay(rawActor: string, nowMillis: number): string {
    if (!rawActor || !rawActor.trim()) {
      return "act_unknown";
    }
    const prevUtcDay = new Date(nowMillis - 86_400_000).toISOString().slice(0, 10);
    return `act_${sha256Prefix16Hex(`${this.seed}:${prevUtcDay}:${rawActor.trim()}`)}`;
  }
}

export function sanitizePathForTelemetry(rawPath: string): string {
  if (!rawPath || !rawPath.trim()) return "/";
  const noQuery = rawPath.split("?")[0]?.split("#")[0] ?? "/";
  const clean = noQuery.replace(/[\r\n\t\x00-\x1f\x7f]/g, "_");
  return clean.length > 120 ? `${clean.slice(0, 120)}...` : clean;
}
