import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import {
  HEADER_OPENSHIELD_RESPONSE_SIGNATURE,
  HEADER_OPENSHIELD_RESPONSE_TIMESTAMP,
  ShieldEngine,
  boundStoreKey,
  computeControlPlaneResponseHmac,
  createAiWalletShield,
  createBolaGuard,
  createControlPlaneManager,
  createFormShield,
  fingerprintToken,
  normalizeIpLiteral,
  resolveTrustedClientIp,
} from "./index.js";
import type { IpResolutionStrategy } from "./types.js";

interface ConformanceVectors {
  ipNormalization: Array<{ input: string; expected: string | null }>;
  proxyResolution: Array<{
    name: string;
    strategy: IpResolutionStrategy;
    maxHops: number;
    directPeer: string | null;
    xff: string | null;
    cfConnectingIp: string | null;
    expected: string;
  }>;
  boundKeys: Array<{ input: string; expected: string }>;
  sessionFingerprints: Array<{ token: string; expected: string | null }>;
  formShieldToken: {
    secretSeed: string;
    issuedAtMillis: number;
    expectedToken: string;
  };
  controlPlaneResponseHmac: {
    secret: string;
    epochSeconds: number;
    projectId: string;
    body: string;
    expectedSignature: string;
  };
}

const vectors = JSON.parse(
  readFileSync(resolve(process.cwd(), "../../spec/conformance-vectors.json"), "utf8"),
) as ConformanceVectors;

describe("OpenShield v1.2.0 Cross-Language Conformance & Hardening (T2-T8)", () => {
  it("T8/T4: matches every IPv4/IPv6 RFC 5952 normalization vector identically to Java", () => {
    for (const vec of vectors.ipNormalization) {
      expect(normalizeIpLiteral(vec.input), `input=${vec.input}`).toBe(vec.expected);
    }

    const engine = new ShieldEngine({ mode: "enforce" });
    engine.allowlistIp("2001:0db8:0000:0000:0000:0000:0000:0001");
    expect(engine.isAllowlistedIp("2001:db8::1")).toBe(true);
    expect(engine.isAllowlistedIp("[2001:DB8:0:0::1]:443")).toBe(true);
  });

  it("T8/T3: matches proxy resolution vectors and enforces fail-closed peer gates", () => {
    for (const vec of vectors.proxyResolution) {
      const headers = new Headers();
      if (vec.xff) headers.set("x-forwarded-for", vec.xff);
      if (vec.cfConnectingIp) headers.set("cf-connecting-ip", vec.cfConnectingIp);
      const actual = resolveTrustedClientIp(headers, vec.strategy, vec.directPeer, {
        maxTrustedProxyHops: vec.maxHops,
      });
      expect(actual, vec.name).toBe(vec.expected);
    }

    // Edge default (directFallback=null, requireTrustedPeer=false): preserves Next.js Edge XFF resolution
    const edgeHeaders = new Headers({ "x-forwarded-for": "203.0.113.55" });
    expect(resolveTrustedClientIp(edgeHeaders, "rightmost_forwarded_for", null)).toBe("203.0.113.55");

    // Node custom server opt-in requireTrustedPeer=true fails closed when peer is null
    expect(
      resolveTrustedClientIp(edgeHeaders, "rightmost_forwarded_for", null, {
        requireTrustedPeer: true,
      }),
    ).toBe("unknown");
  });

  it("T8/T6: produces byte-for-byte identical hash-bounded keys across Java, AiWalletShield, and BolaGuard", async () => {
    for (const vec of vectors.boundKeys) {
      const actual = boundStoreKey(vec.input);
      expect(actual).toBe(vec.expected);
      expect(actual.length).toBeLessThanOrEqual(256);
    }

    // Two >256 char actor IDs sharing an identical 285-char prefix MUST NOT share AI Wallet budgets
    const longActorA = vectors.boundKeys[1]!.input;
    const longActorB = vectors.boundKeys[2]!.input;
    const wallet = createAiWalletShield({
      inputMicrosPerMillionTokens: 1_000_000,
      outputMicrosPerMillionTokens: 1_000_000,
      maxActorDailyMicros: 5_000,
      maxGlobalDailyMicros: 50_000,
    });
    expect(wallet.tryReserve(longActorA, 4_000, 0).allowed).toBe(true);
    expect(wallet.tryReserve(longActorA, 2_000, 0).allowed).toBe(false);
    // Distinct suffix B must still have its full independent budget!
    expect(wallet.tryReserve(longActorB, 4_000, 0).allowed).toBe(true);

    // Same isolation in createBolaGuard
    const engine = new ShieldEngine({ mode: "enforce", onEvent: () => {} });
    const bola = createBolaGuard({
      engine,
      isOwner: () => false,
      maxUnauthorizedProbes: 2,
    });
    await bola.verifyOwnership({
      method: "GET",
      rawPath: "/api/patients/p1",
      clientIp: "203.0.113.10",
      actorId: longActorA,
      actorTier: "STANDARD",
      sessionFingerprint: "sfp_a",
      resourceType: "patient",
      resourceId: "p1",
    });
    const bFirst = await bola.verifyOwnership({
      method: "GET",
      rawPath: "/api/patients/p2",
      clientIp: "203.0.113.10",
      actorId: longActorB,
      actorTier: "STANDARD",
      sessionFingerprint: "sfp_b",
      resourceType: "patient",
      resourceId: "p2",
    });
    expect(bFirst.reason).toBe("BOLA_IDOR_ATTEMPT");
    expect(bFirst.httpStatus).toBe(403);
  });

  it("T8: matches session fingerprints, FormShield HMAC token, and Control Plane response HMAC", async () => {
    for (const vec of vectors.sessionFingerprints) {
      expect(fingerprintToken(vec.token)).toBe(vec.expected);
    }

    const fs = createFormShield({
      secretSeed: vectors.formShieldToken.secretSeed,
      clock: () => vectors.formShieldToken.issuedAtMillis,
    });
    expect(fs.issueTimestampToken()).toBe(vectors.formShieldToken.expectedToken);

    const cpSig = await computeControlPlaneResponseHmac(
      vectors.controlPlaneResponseHmac.secret,
      vectors.controlPlaneResponseHmac.epochSeconds,
      vectors.controlPlaneResponseHmac.projectId,
      vectors.controlPlaneResponseHmac.body,
    );
    expect(cpSig).toBe(vectors.controlPlaneResponseHmac.expectedSignature);
  });

  it("T2/T5: enforces idempotent AI Wallet settlement, release, TTL expiry, and cross-midnight UTC isolation", () => {
    let nowMs = Date.parse("2027-01-02T23:59:55Z");
    const wallet = createAiWalletShield({
      inputMicrosPerMillionTokens: 1_000_000,
      outputMicrosPerMillionTokens: 2_000_000,
      maxActorDailyMicros: 20_000,
      maxGlobalDailyMicros: 40_000,
      clock: () => nowMs,
    });

    // Reserve 9000 micros on Day 1
    const r1 = wallet.tryReserve("doc-1", 1_000, 4_000);
    expect(r1.allowed).toBe(true);
    expect(r1.reservationId).toMatch(/^res_[0-9a-f]{24}$/);
    expect(wallet.globalSpentTodayMicros()).toBe(9_000);

    // Settle twice -> second call is an idempotent no-op!
    expect(wallet.settleReservation(r1.reservationId, 1_000, 500)).toBe(true);
    expect(wallet.globalSpentTodayMicros()).toBe(2_000);
    expect(wallet.settleReservation(r1.reservationId, 1_000, 500)).toBe(false);
    expect(wallet.releaseReservation(r1.reservationId)).toBe(false);
    expect(wallet.globalSpentTodayMicros()).toBe(2_000);
    expect(wallet.duplicateOrExpiredSettlementsIgnored()).toBe(2);

    // Reserve on Day 1 just before midnight, cross midnight, reserve on Day 2, then settle Day 1
    const rPreMidnight = wallet.tryReserve("doc-1", 1_000, 3_000);
    expect(rPreMidnight.allowed).toBe(true);
    nowMs = Date.parse("2027-01-03T00:00:05Z");
    expect(wallet.globalSpentTodayMicros()).toBe(0);

    const rDay2 = wallet.tryReserve("doc-1", 1_000, 1_000);
    expect(rDay2.allowed).toBe(true);
    expect(wallet.globalSpentTodayMicros()).toBe(3_000);

    // Settling Day 1 reservation with refund must NEVER corrupt Day 2 global spend
    expect(wallet.settleReservation(rPreMidnight.reservationId, 100, 100)).toBe(true);
    expect(wallet.globalSpentTodayMicros()).toBe(3_000);

    // Release Day 2 reservation -> refunds exactly once
    expect(wallet.releaseReservation(rDay2.reservationId)).toBe(true);
    expect(wallet.globalSpentTodayMicros()).toBe(0);
    expect(wallet.releaseReservation(rDay2.reservationId)).toBe(false);

    // Expired reservation (> 30 min) fails safe without refunding
    const rExp = wallet.tryReserve("doc-1", 1_000, 1_000);
    expect(rExp.allowed).toBe(true);
    nowMs += 31 * 60 * 1000;
    expect(wallet.settleReservation(rExp.reservationId, 10, 10)).toBe(false);
    expect(wallet.globalSpentTodayMicros()).toBe(3_000);
  });

  it("T7: verifies signed Control Plane responses, rejects tampering/tenant mismatch, and tracks healthMetrics", async () => {
    const engine = new ShieldEngine({ mode: "observe" });
    const secret = "sync-secret-v120";
    const body = JSON.stringify({
      accepted: true,
      projectId: "medflow-prod",
      policyVersion: 7,
      desiredPolicy: {
        mode: "enforce",
        allowlistedIps: ["2001:0db8:0000:0000::5", "bad-ip"],
      },
    });

    const cpStrict = createControlPlaneManager({
      engine,
      endpointUrl: "https://openshield.cloud/api/v1/sync",
      projectId: "medflow-prod",
      apiKey: "osk_live_1",
      syncSecret: secret,
      requireSignedResponses: true,
    });

    // 1. Unsigned response rejected when requireSignedResponses=true
    const unsignedOutcome = await cpStrict.syncWithCloud(async () => new Response(body, { status: 200 }));
    expect(unsignedOutcome.delivered).toBe(false);
    expect(unsignedOutcome.policyApplied).toBe(false);
    expect(engine.currentMode()).toBe("observe");

    // 2. Tampered signature rejected
    const badSigOutcome = await cpStrict.syncWithCloud(async () => {
      const ts = Math.floor(Date.now() / 1000);
      return new Response(body, {
        status: 200,
        headers: {
          [HEADER_OPENSHIELD_RESPONSE_TIMESTAMP]: String(ts),
          [HEADER_OPENSHIELD_RESPONSE_SIGNATURE]: "sha256=0000000000000000000000000000000000000000000000000000000000000000",
        },
      });
    });
    expect(badSigOutcome.delivered).toBe(false);
    expect(engine.currentMode()).toBe("observe");

    // 3. Valid signed response accepted & IPv6 allowlist normalized (dropping invalid IP)
    const validOutcome = await cpStrict.syncWithCloud(async () => {
      const ts = Math.floor(Date.now() / 1000);
      const sig = await computeControlPlaneResponseHmac(secret, ts, "medflow-prod", body);
      return new Response(body, {
        status: 200,
        headers: {
          [HEADER_OPENSHIELD_RESPONSE_TIMESTAMP]: String(ts),
          [HEADER_OPENSHIELD_RESPONSE_SIGNATURE]: sig,
        },
      });
    });
    expect(validOutcome.delivered).toBe(true);
    expect(validOutcome.policyApplied).toBe(true);
    expect(engine.currentMode()).toBe("enforce");
    expect(engine.allowlistedIps()).toEqual(["2001:db8::5"]);

    const health = cpStrict.healthMetrics();
    expect(health.invalidResponseSignatures).toBe(2);
    expect(health.syncFailures).toBe(2);
  });
});
