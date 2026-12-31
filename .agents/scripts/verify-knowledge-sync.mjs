import { execFileSync } from "node:child_process";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));
export const REPO_ROOT = resolve(__dirname, "..", "..");

const MAX_AGENTS_MD_BYTES = 20_000;
const MAX_SKILL_LINES = 160;

function readText(relPath) {
  const abs = join(REPO_ROOT, relPath);
  return existsSync(abs) ? readFileSync(abs, "utf8") : null;
}

function extractRegex(text, regex, label, issues) {
  if (!text) {
    issues.push(`Missing required file for ${label}`);
    return null;
  }
  const match = text.match(regex);
  if (!match || !match[1]) {
    issues.push(`Could not extract version from ${label}`);
    return null;
  }
  return match[1].trim();
}

function extractRootPomVersion(xml, issues) {
  if (!xml) {
    issues.push("Missing root pom.xml");
    return null;
  }
  const withoutParent = xml.replace(/<parent>[\s\S]*?<\/parent>/, "");
  const match = withoutParent.match(/<artifactId>openshield-parent<\/artifactId>\s*<version>([^<]+)<\/version>/);
  if (!match) {
    issues.push("Could not extract openshield-parent version from root pom.xml");
    return null;
  }
  return match[1].trim();
}

function extractChildParentVersion(xml, relPath, issues) {
  if (!xml) {
    issues.push(`Missing ${relPath}`);
    return null;
  }
  const parentBlock = xml.match(/<parent>([\s\S]*?)<\/parent>/);
  const ver = parentBlock?.[1]?.match(/<version>([^<]+)<\/version>/)?.[1]?.trim();
  if (!ver) {
    issues.push(`Could not extract <parent><version> from ${relPath}`);
    return null;
  }
  return ver;
}

function collectMarkdownFiles(dirAbs, acc = []) {
  if (!existsSync(dirAbs)) return acc;
  for (const entry of readdirSync(dirAbs, { withFileTypes: true })) {
    if (entry.name === "node_modules" || entry.name === ".git" || entry.name === "target") continue;
    const full = join(dirAbs, entry.name);
    if (entry.isDirectory()) {
      collectMarkdownFiles(full, acc);
    } else if (entry.isFile() && entry.name.endsWith(".md")) {
      acc.push(full);
    }
  }
  return acc;
}

function checkRelativeMarkdownLinks(mdFileAbs, issues) {
  const raw = readFileSync(mdFileAbs, "utf8");
  // Strip fenced code blocks and inline code spans before scanning links
  const stripped = raw.replace(/```[\s\S]*?```/g, "").replace(/`[^`\r\n]+`/g, "");
  const linkRegex = /\[[^\]]+\]\(([^)]+)\)/g;
  let m;
  while ((m = linkRegex.exec(stripped)) !== null) {
    const target = m[1].trim().split("#")[0].split("?")[0];
    if (
      !target ||
      target.startsWith("http://") ||
      target.startsWith("https://") ||
      target.startsWith("mailto:") ||
      target.startsWith("file://") ||
      target.startsWith("conversation://")
    ) {
      continue;
    }
    const resolvedTarget = resolve(dirname(mdFileAbs), target);
    if (!existsSync(resolvedTarget)) {
      const relSource = mdFileAbs.slice(REPO_ROOT.length + 1).replace(/\\/g, "/");
      issues.push(`Broken relative link in ${relSource}: '${m[1]}'`);
    }
  }
}

function getGitChangedFiles() {
  try {
    const out = execFileSync("git", ["status", "--porcelain"], {
      cwd: REPO_ROOT,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
    });
    return out
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter(Boolean)
      .map((line) => {
        const pathPart = line.slice(2).trim();
        const arrowIdx = pathPart.indexOf(" -> ");
        const clean = arrowIdx >= 0 ? pathPart.slice(arrowIdx + 4) : pathPart;
        return clean.replace(/^"|"$/g, "").replace(/\\/g, "/");
      });
  } catch {
    return [];
  }
}

export function runVerification({ strictWorkingTree = false } = {}) {
  const issues = [];

  // 1. Check required foundation files & AGENTS.md budget
  const requiredFiles = [
    "AGENTS.md",
    "docs/architecture-and-contracts.md",
    "docs/knowledge-log.md",
    ".agents/hooks.json",
  ];
  for (const rel of requiredFiles) {
    if (!existsSync(join(REPO_ROOT, rel))) {
      issues.push(`Missing required knowledge/governance file: ${rel}`);
    }
  }

  const agentsPath = join(REPO_ROOT, "AGENTS.md");
  if (existsSync(agentsPath)) {
    const size = statSync(agentsPath).size;
    if (size > MAX_AGENTS_MD_BYTES) {
      issues.push(
        `AGENTS.md exceeds progressive budget (${size} bytes > ${MAX_AGENTS_MD_BYTES} bytes). Move details into .agents/skills/ or docs/.`,
      );
    }
  }

  // 2. Verify 6-way SDK version parity
  const versions = {
    "pom.xml": extractRootPomVersion(readText("pom.xml"), issues),
    "openshield-core/pom.xml": extractChildParentVersion(
      readText("openshield-core/pom.xml"),
      "openshield-core/pom.xml",
      issues,
    ),
    "openshield-spring-boot-starter/pom.xml": extractChildParentVersion(
      readText("openshield-spring-boot-starter/pom.xml"),
      "openshield-spring-boot-starter/pom.xml",
      issues,
    ),
    "ControlPlaneManager.java": extractRegex(
      readText(
        "openshield-core/src/main/java/io/openshield/core/controlplane/ControlPlaneManager.java",
      ),
      /SDK_VERSION\s*=\s*"([^"]+)"/,
      "ControlPlaneManager.java",
      issues,
    ),
    "packages/nextjs/package.json": (() => {
      const raw = readText("packages/nextjs/package.json");
      if (!raw) {
        issues.push("Missing packages/nextjs/package.json");
        return null;
      }
      try {
        return String(JSON.parse(raw).version ?? "");
      } catch {
        issues.push("Invalid JSON in packages/nextjs/package.json");
        return null;
      }
    })(),
    "packages/nextjs/src/controlPlane.ts": extractRegex(
      readText("packages/nextjs/src/controlPlane.ts"),
      /OPENSHIELD_SDK_VERSION\s*=\s*"([^"]+)"/,
      "packages/nextjs/src/controlPlane.ts",
      issues,
    ),
  };

  const canonicalVersion = versions["ControlPlaneManager.java"];
  if (canonicalVersion) {
    for (const [label, ver] of Object.entries(versions)) {
      if (ver && ver !== canonicalVersion) {
        issues.push(
          `SDK version mismatch: ${label} has '${ver}' vs ControlPlaneManager.java '${canonicalVersion}'`,
        );
      }
    }

    // 3. Check public READMEs & PUBLISHING.md for stale versions or legacy npm scope
    const docTargets = ["README.md", "PUBLISHING.md", "packages/nextjs/README.md"];
    for (const docRel of docTargets) {
      const content = readText(docRel);
      if (!content) continue;
      if (content.includes("@openshield/nextjs")) {
        issues.push(
          `${docRel} references legacy scope '@openshield/nextjs' instead of '@open-shield/nextjs'`,
        );
      }
      for (const m of content.matchAll(/<version>(\d+\.\d+\.\d+)<\/version>/g)) {
        if (m[1] !== canonicalVersion) {
          issues.push(
            `${docRel} has stale Maven snippet <version>${m[1]}</version> (expected ${canonicalVersion})`,
          );
        }
      }
      for (const m of content.matchAll(/openshield-nextjs-(\d+\.\d+\.\d+)\.tgz/g)) {
        if (m[1] !== canonicalVersion) {
          issues.push(
            `${docRel} has stale tarball version openshield-nextjs-${m[1]}.tgz (expected ${canonicalVersion})`,
          );
        }
      }
    }
  }

  // 4. Validate all skills (frontmatter + progressive disclosure line cap)
  const skillsRoot = join(REPO_ROOT, ".agents", "skills");
  if (existsSync(skillsRoot)) {
    for (const entry of readdirSync(skillsRoot, { withFileTypes: true })) {
      if (!entry.isDirectory()) continue;
      const skillFile = join(skillsRoot, entry.name, "SKILL.md");
      if (!existsSync(skillFile)) {
        issues.push(`Skill folder .agents/skills/${entry.name} is missing SKILL.md`);
        continue;
      }
      const text = readFileSync(skillFile, "utf8");
      const lines = text.split(/\r?\n/).length;
      if (lines > MAX_SKILL_LINES) {
        issues.push(
          `.agents/skills/${entry.name}/SKILL.md is ${lines} lines (limit ${MAX_SKILL_LINES}). Extract deep details into references/*.md.`,
        );
      }
      const fm = text.match(/^---\r?\n([\s\S]*?)\r?\n---/);
      if (!fm) {
        issues.push(`.agents/skills/${entry.name}/SKILL.md is missing YAML frontmatter`);
      } else {
        const nameMatch = fm[1].match(/^name:\s*(.+)$/m);
        const descMatch = fm[1].match(/^description:/m);
        if (!nameMatch || nameMatch[1].trim() !== entry.name) {
          issues.push(
            `.agents/skills/${entry.name}/SKILL.md frontmatter 'name' must equal '${entry.name}'`,
          );
        }
        if (!descMatch) {
          issues.push(`.agents/skills/${entry.name}/SKILL.md frontmatter is missing 'description'`);
        }
      }
    }
  }

  // 5. Check relative Markdown links across governance & docs files
  const mdFilesToScan = [
    join(REPO_ROOT, "AGENTS.md"),
    join(REPO_ROOT, "CLAUDE.md"),
    join(REPO_ROOT, "README.md"),
    join(REPO_ROOT, "PUBLISHING.md"),
    join(REPO_ROOT, "packages", "nextjs", "README.md"),
    ...collectMarkdownFiles(join(REPO_ROOT, ".agents")),
    ...collectMarkdownFiles(join(REPO_ROOT, "docs")),
  ].filter((p) => existsSync(p));

  for (const mdPath of mdFilesToScan) {
    checkRelativeMarkdownLinks(mdPath, issues);
  }

  // 6. Working-tree source -> knowledge/docs coupling check
  const changedFiles = getGitChangedFiles();
  const changedProdFiles = changedFiles.filter((f) => {
    if (
      f.startsWith("openshield-core/src/main/") ||
      f.startsWith("openshield-spring-boot-starter/src/main/")
    ) {
      return true;
    }
    if (f.startsWith("packages/nextjs/src/") && !f.endsWith(".test.ts")) {
      return true;
    }
    return false;
  });

  const changedKnowledgeOrDocs = changedFiles.filter(
    (f) =>
      f === "AGENTS.md" ||
      f === "README.md" ||
      f === "PUBLISHING.md" ||
      f === "packages/nextjs/README.md" ||
      f.startsWith("docs/") ||
      f.startsWith(".agents/skills/"),
  );

  if (strictWorkingTree && changedProdFiles.length > 0 && changedKnowledgeOrDocs.length === 0) {
    issues.push(
      `Production runtime files modified (${changedProdFiles.slice(0, 4).join(", ")}${changedProdFiles.length > 4 ? ", ..." : ""}) without updating any skill (.agents/skills/) or doc (docs/knowledge-log.md, README.md).`,
    );
  }

  return {
    ok: issues.length === 0,
    sdkVersion: canonicalVersion,
    issues,
    changedProdFiles,
    changedKnowledgeOrDocs,
  };
}

const isCliEntry =
  process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isCliEntry) {
  const strictWorkingTree = process.argv.includes("--strict-working-tree");
  const asJson = process.argv.includes("--json");
  const res = runVerification({ strictWorkingTree });

  if (asJson) {
    process.stdout.write(`${JSON.stringify(res, null, 2)}\n`);
  } else if (res.ok) {
    console.log(
      `[OpenShield Knowledge Sync] OK — SDK v${res.sdkVersion} verified across 6 touchpoints, skills, and docs.`,
    );
  } else {
    console.error(`[OpenShield Knowledge Sync] FAILED (${res.issues.length} issue(s)):`);
    for (const issue of res.issues) {
      console.error(`  - ${issue}`);
    }
  }
  process.exit(res.ok ? 0 : 1);
}
