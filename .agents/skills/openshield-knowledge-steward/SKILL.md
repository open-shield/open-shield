---
name: openshield-knowledge-steward
description: >-
  Progressive knowledge management and documentation synchronization runbook
  for open-shield. Use whenever adding features, changing config properties or
  sync contracts, fixing non-trivial bugs, bumping SDK versions, auditing doc
  drift, or creating/updating skills and docs.
---

# OpenShield Progressive Knowledge & Docs Steward

This skill governs how technical knowledge and documentation in `open-shield` improve **automatically, progressively, and without context bloat**.

---

## 1. Progressive Disclosure Rules (Anti-Bloat)

1. **`AGENTS.md` (`<= 10 KB`)**: Contains only global invariants, repo map, the Change-to-Knowledge trigger table, and verification commands. Never dump long code snippets or historical changelogs into `AGENTS.md`.
2. **`.agents/skills/<domain>/SKILL.md` (`<= 140` lines)**:
   - Frontmatter `description` must state **what** the skill covers and **when** to activate it (third-person trigger keywords).
   - Body holds high-signal invariants, checklists, pitfalls, and verification commands.
   - Move detailed field tables, wire schemas, and multi-language examples into `.agents/skills/<domain>/references/<topic>.md` and link them via relative Markdown links (`[label](./references/<topic>.md)`).
3. **`docs/knowledge-log.md` (Append-Only Engineering Ledger)**:
   - Every non-trivial feature, cross-runtime parity subtlety, or bug root cause appends a short structured block (`5–12` lines) at the top of `docs/knowledge-log.md`.
   - When an entry establishes a permanent invariant, promote a 1–2 line rule into the owning `SKILL.md` so future agents apply it immediately.
4. **Public & Cross-Repo Docs**:
   - Keep `README.md`, `PUBLISHING.md`, `packages/nextjs/README.md`, and `docs/architecture-and-contracts.md` aligned with the active `SDK_VERSION`.
   - Whenever public SDK config, annotations, or `/api/v1/sync` fields change, flag or update `../openshield-cloud/src/components/DeveloperDocsClient.tsx` and `LandingPageClient.tsx`.

---

## 2. Step-by-Step Harvest Procedure (End of Every Change)

1. **Classify the diff** (`git status` / `git diff --stat`):
   - *Internal refactor / test-only*: No doc change required unless a new testing pitfall was discovered.
   - *Bug fix*: Add a 1-line pitfall bullet in the owning `SKILL.md` + short root-cause note in `docs/knowledge-log.md`.
   - *New config / API / ring / sync field*: Update owning `SKILL.md` + `references/`, `docs/architecture-and-contracts.md`, `docs/knowledge-log.md`, and `README` quickstarts.
   - *Release bump*: Synchronize all 6 version files + all `README.md` / `PUBLISHING.md` snippets (see `openshield-release-publishing`).
2. **Execute automated verification**:
   ```powershell
   node .agents/scripts/verify-knowledge-sync.mjs --strict-working-tree
   ```
3. **Resolve all findings**:
   - Broken relative links in `AGENTS.md`, `.agents/skills/**`, or `docs/**`.
   - `SKILL.md` exceeding the progressive line budget (`> 150` lines → extract to `references/`).
   - Version mismatches across Maven POMs, `ControlPlaneManager.java`, `packages/nextjs`, and Markdown quickstart snippets.
   - Unaccompanied source modifications (code changed without corresponding skill/doc update).

---

## 3. Lifecycle Hook Behavior (`.agents/hooks.json`)

- The `Stop` hook executes [`.agents/scripts/knowledge-stop-hook.mjs`](../../scripts/knowledge-stop-hook.mjs) when a turn ends.
- If uncommitted production changes (`openshield-core/src/main`, `openshield-spring-boot-starter/src/main`, or `packages/nextjs/src` non-test files) exist without any skill/doc update—or if static drift is present—the hook triggers **one** automatic continuation pass (`decision: "continue"`) so the agent completes the knowledge harvest before stopping.
- State is deduplicated per diff signature in `scratch/.knowledge_hook_state.json` so pure Q&A turns or acknowledged diffs never loop.
