---
name: openshield-release-publishing
description: >-
  Guide to bumping OpenShield SDK versions, keeping all 6 code version
  touchpoints and documentation snippets synchronized, running release-profile
  verification, and publishing to GitHub Releases, GitHub Packages Maven, and
  npmjs (@open-shield/nextjs). Use whenever cutting a release or bumping
  versions.
---

# OpenShield Release & Multi-Channel Publishing Guide

Every OpenShield release (`vX.Y.Z`) ships Java 21+ Maven artifacts (`cloud.openshield:*`) and the Next.js npm package (`@open-shield/nextjs`) in lockstep.

---

## 1. The 6 Mandatory Code Version Touchpoints

All 6 files MUST carry the exact same `X.Y.Z` string (enforced automatically by `node .agents/scripts/verify-knowledge-sync.mjs`):

1. `pom.xml` (`<version>X.Y.Z</version>`)
2. `openshield-core/pom.xml` (`<parent><version>X.Y.Z</version></parent>`)
3. `openshield-spring-boot-starter/pom.xml` (`<parent><version>X.Y.Z</version></parent>`)
4. `openshield-core/src/main/java/io\openshield/core/controlplane/ControlPlaneManager.java` (`public static final String SDK_VERSION = "X.Y.Z";`)
5. `packages/nextjs/package.json` (`"version": "X.Y.Z"`)
6. `packages/nextjs/src/controlPlane.ts` (`export const OPENSHIELD_SDK_VERSION = "X.Y.Z";`)

---

## 2. Mandatory Documentation & Cross-Repo Snippet Sync

Before tagging `vX.Y.Z`, update version snippets and verify canonical package/org names (`@open-shield/nextjs` and `open-shield/open-shield` — never legacy `@openshield/nextjs`):

1. [`README.md`](../../../README.md) (Maven `<version>` and GitHub Release tarball URL)
2. [`PUBLISHING.md`](../../../PUBLISHING.md) (tarball install snippet and distribution examples)
3. [`packages/nextjs/README.md`](../../../packages/nextjs/README.md) (tarball install snippet)
4. [`docs/knowledge-log.md`](../../../docs/knowledge-log.md) (add `vX.Y.Z` release summary entry)
5. Companion SaaS repo (`../openshield-cloud`): update `SPRING_SNIPPET` / `SNIPPETS.springQuickstart` in `src/components/LandingPageClient.tsx` and `src/components/DeveloperDocsClient.tsx`.

---

## 3. Pre-Release Verification Sequence

```powershell
# 1. Automated 6-way version + docs + skills drift gate
node .agents/scripts/verify-knowledge-sync.mjs

# 2. Full Maven release profile (unit tests + sources.jar + javadoc.jar)
mvn -B -ntp -Prelease clean verify

# 3. Full Next.js ESM build & Vitest suite
Push-Location packages/nextjs; npm test; npm run build; Pop-Location
```

---

## 4. Tag & CI Pipeline (`.github/workflows/release-sdk.yml`)

Only when explicitly authorized by the user:
1. Commit: `git commit -am "chore(release): vX.Y.Z"`
2. Tag: `git tag vX.Y.Z`
3. Push: `git push origin main --tags`
4. GitHub Actions publishes (idempotent & rerun-safe across all 4 steps):
   - Signed GitHub Release with JARs, `-sources.jar`, `-javadoc.jar`, `open-shield-nextjs-X.Y.Z.tgz`, and `SHA256SUMS.txt` (created in two retry-wrapped steps — metadata first, `gh release upload --clobber` second — to avoid GitHub Releases API multipart `HTTP 500` races, with optional `workflow_dispatch` `release_tag` repair input).
   - GitHub Packages Maven Registry (`https://maven.pkg.github.com/open-shield/open-shield`, ignoring `409 Conflict` on job reruns).
   - Maven Central (`cloud.openshield:*` via `-Prelease,central`, GPG-signed, when `MAVEN_CENTRAL_USERNAME`, `MAVEN_CENTRAL_TOKEN`, `MAVEN_GPG_PRIVATE_KEY`, and `MAVEN_GPG_PASSPHRASE` are configured).
   - Public npm Registry (`@open-shield/nextjs` with OIDC `--provenance` when `NPM_TOKEN` is configured, pre-checking `npm view @open-shield/nextjs@X.Y.Z` so workflow reruns never fail on already-published versions).
