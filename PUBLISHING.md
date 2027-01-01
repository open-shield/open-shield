# OpenShield SDK Distribution & Commercial Release Guide

This document explains how **OpenShield** (`io.openshield` & `@open-shield/nextjs`) is packaged, released, and distributed to B2B customers under the **Open-Core** model.

---

## 1. Open-Core Architecture & Monetization Split

| Tier | Artifacts / Components | License | Commercial Role |
| :--- | :--- | :--- | :--- |
| **Data Plane SDKs** (In-App Runtime) | `io.openshield:openshield-core`, `io.openshield:openshield-spring-boot-starter`, `@open-shield/nextjs` | **Apache-2.0** ([`LICENSE`](./LICENSE)) | Frictionless developer adoption, auditable zero-PII code, zero added network latency, zero vendor lock-in anxiety for enterprise CISOs. |
| **Control Plane & Enterprise Suite** | Hosted Multi-Tenant Security Console, Fleet Policy Sync (`ControlPlaneSyncClient` cloud receiver), Slack/Webhook SIEM connectors, Managed GDPR Art. 32 / NIS2 Attestation Vault | **Commercial SaaS / Enterprise License** | Paid recurring B2B subscription (Pro / Business / Enterprise tiers). |

---

## 2. Distribution Channels Configured Out of the Box

Every tagged release (`vX.Y.Z`, e.g. `v0.9.0`) triggers [`.github/workflows/release-sdk.yml`](./.github/workflows/release-sdk.yml), which publishes across **three channels simultaneously**:

### Channel A — GitHub Releases (Universal Zero-Token Install + `SHA256SUMS.txt`)
- Automatically attaches:
  - `openshield-core-<version>.jar` (`+ -sources.jar`, `+ -javadoc.jar`)
  - `openshield-spring-boot-starter-<version>.jar` (`+ -sources.jar`, `+ -javadoc.jar`)
  - `openshield-nextjs-<version>.tgz`
  - `SHA256SUMS.txt` (cryptographic integrity checksums)
- **Next.js customers can install immediately with zero credentials**:
  ```bash
  npm install https://github.com/open-shield/open-shield/releases/download/v0.9.0/openshield-nextjs-0.9.0.tgz
  ```
- **Hermetic / Air-Gapped Spring Boot customers** can vendor the Maven repository layout in one command:
  ```bash
  mvn -B -ntp -Prelease deploy -DaltDeploymentRepository=vendored::file:./vendor/maven-repo
  ```

### Channel B — GitHub Packages Maven Registry (`https://maven.pkg.github.com/open-shield/open-shield`)
- Published automatically on every `v*.*.*` tag using `GITHUB_TOKEN` (requires zero external secrets).
- Includes `-sources.jar` and `-javadoc.jar` so enterprise developers get full Javadoc hover and step-into debugging in IntelliJ IDEA / Eclipse / VS Code.

### Channel C — Public npm Registry (`@open-shield/nextjs` on `npmjs.com`)
- Configured with **SLSA build provenance** (`npm publish --provenance --access public` via GitHub Actions OIDC `id-token: write`).
- **One-time activation step**:
  1. Sign in to [npmjs.com](https://www.npmjs.com/) and create the public `@open-shield` organization (free for public packages).
  2. Generate a **Granular Access Token** (`Read and write` on `@open-shield/*`, `Bypass 2FA for automation` enabled).
  3. Add it to GitHub at **Settings -> Secrets and variables -> Actions -> New repository secret** named `NPM_TOKEN`.
  4. Re-run the `Release OpenShield SDKs` workflow (or push the next `v0.4.x` tag).

### Channel D — Public Maven Central (Optional Upgrade via Sonatype Central Portal)
When ready to publish `io.openshield` to Maven Central (`repo1.maven.org`) so Java customers don't even need a `<repositories>` block:
1. Verify namespace `io.openshield` (or `io.github.oraziospada17`) on [central.sonatype.com](https://central.sonatype.com/).
2. Our `release` profile in [`pom.xml`](./pom.xml) already generates all required Maven Central metadata (`<licenses>`, `<developers>`, `<scm>`, `-sources.jar`, and `-javadoc.jar`).
3. Add `maven-gpg-plugin` + `central-publishing-maven-plugin` using GitHub Secrets (`MAVEN_CENTRAL_USERNAME`, `MAVEN_CENTRAL_TOKEN`, `MAVEN_GPG_PRIVATE_KEY`, `MAVEN_GPG_PASSPHRASE`).

---

## 3. How to Cut a New Release

1. Bump the version in:
   - `pom.xml`, `openshield-core/pom.xml`, `openshield-spring-boot-starter/pom.xml`
   - `ControlPlaneManager.java` (`SDK_VERSION`)
   - `packages/nextjs/package.json` and `packages/nextjs/src/controlPlane.ts` (`OPENSHIELD_SDK_VERSION`)
2. Verify both suites locally:
   ```bash
   mvn -B -ntp -Prelease clean verify
   cd packages/nextjs && npm test && npm run build
   ```
3. Commit, tag, and push:
   ```bash
   git commit -am "chore(release): vX.Y.Z"
   git tag vX.Y.Z
   git push origin main --tags
   ```
4. GitHub Actions automatically verifies all tests, publishes Maven artifacts to GitHub Packages, publishes `@open-shield/nextjs` to npm (if `NPM_TOKEN` is set), and creates the signed GitHub Release with `SHA256SUMS.txt`.
