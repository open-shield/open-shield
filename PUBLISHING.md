# OpenShield SDK Distribution & Commercial Release Guide

This document explains how **OpenShield** (`cloud.openshield` & `@open-shield/nextjs`) is packaged, released, and distributed to B2B customers under the **Open-Core** model.

---

## 1. Open-Core Architecture & Monetization Split

| Tier | Artifacts / Components | License | Commercial Role |
| :--- | :--- | :--- | :--- |
| **Data Plane SDKs** (In-App Runtime) | `cloud.openshield:openshield-core`, `cloud.openshield:openshield-spring-boot-starter`, `@open-shield/nextjs` | **Apache-2.0** ([`LICENSE`](./LICENSE)) | Frictionless developer adoption, auditable zero-PII code, zero added network latency, zero vendor lock-in anxiety for enterprise CISOs. |
| **Control Plane & Enterprise Suite** | Hosted Multi-Tenant Security Console, Fleet Policy Sync (`ControlPlaneSyncClient` cloud receiver), Slack/Webhook SIEM connectors, Managed GDPR Art. 32 / NIS2 Attestation Vault | **Commercial SaaS / Enterprise License** | Paid recurring B2B subscription (Pro / Business / Enterprise tiers). |

---

## 2. Distribution Channels Configured Out of the Box

Every tagged release (`vX.Y.Z`, e.g. `v1.2.0`) triggers [`.github/workflows/release-sdk.yml`](./.github/workflows/release-sdk.yml), which publishes across **four channels simultaneously** (GitHub Releases, GitHub Packages, Maven Central, and npm):

### Channel A — GitHub Releases (Universal Zero-Token Install + `SHA256SUMS.txt`)
- Automatically attaches:
  - `openshield-core-<version>.jar` (`+ -sources.jar`, `+ -javadoc.jar`)
  - `openshield-spring-boot-starter-<version>.jar` (`+ -sources.jar`, `+ -javadoc.jar`)
  - `openshield-nextjs-<version>.tgz`
  - `SHA256SUMS.txt` (cryptographic integrity checksums)
- **Next.js customers can install immediately with zero credentials**:
  ```bash
  npm install https://github.com/open-shield/open-shield/releases/download/v1.2.0/open-shield-nextjs-1.2.0.tgz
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

### Channel D — Public Maven Central (`cloud.openshield` via Sonatype Central Portal)
Configured in [`pom.xml`](./pom.xml) (`central` profile with `maven-gpg-plugin:3.2.7` + `central-publishing-maven-plugin:0.12.0`) and [`.github/workflows/release-sdk.yml`](./.github/workflows/release-sdk.yml) so Java customers can install `cloud.openshield:openshield-spring-boot-starter` with zero `<repositories>` config:
1. Verify namespace `cloud.openshield` on [central.sonatype.com](https://central.sonatype.com/) via DNS TXT record on `openshield.cloud`.
2. Generate a Sonatype Central **User Token** (`MAVEN_CENTRAL_USERNAME`, `MAVEN_CENTRAL_TOKEN`) and a GPG signing keypair (`gpg --full-generate-key`, publish public key to `keys.openpgp.org`).
3. Add 4 GitHub Repository Secrets (`MAVEN_CENTRAL_USERNAME`, `MAVEN_CENTRAL_TOKEN`, `MAVEN_GPG_PRIVATE_KEY`, `MAVEN_GPG_PASSPHRASE`) and run the `Release OpenShield SDKs` workflow (or push a `vX.Y.Z` tag).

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
