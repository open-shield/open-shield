import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { runVerification } from "./verify-knowledge-sync.mjs";

function allowStop() {
  process.stdout.write('{"decision":"allow"}\n');
}

async function readStdinJson() {
  const chunks = [];
  for await (const chunk of process.stdin) {
    chunks.push(chunk);
  }
  const raw = Buffer.concat(chunks).toString("utf8").trim();
  return raw ? JSON.parse(raw) : {};
}

try {
  const input = await readStdinJson();

  // Never chain multiple forced continuations in the same turn, and only act on normal turn completion
  if (
    input.continuationActive === true ||
    (input.terminationReason && input.terminationReason !== "NO_TOOL_CALL")
  ) {
    allowStop();
    process.exit(0);
  }

  const verification = runVerification({ strictWorkingTree: true });
  if (verification.ok) {
    allowStop();
    process.exit(0);
  }

  const signature = createHash("sha256")
    .update(
      JSON.stringify({
        conv: input.conversationId ?? "default",
        issues: verification.issues,
        prod: verification.changedProdFiles,
      }),
      "utf8",
    )
    .digest("hex")
    .slice(0, 20);

  const statePath = input.artifactDirectoryPath
    ? join(input.artifactDirectoryPath, "scratch", ".knowledge_hook_state.json")
    : join(tmpdir(), "openshield-knowledge-hook-state.json");

  let seenSignatures = [];
  try {
    if (existsSync(statePath)) {
      const parsed = JSON.parse(readFileSync(statePath, "utf8"));
      if (Array.isArray(parsed?.seen)) seenSignatures = parsed.seen;
    }
  } catch {
    seenSignatures = [];
  }

  // Prompt at most once per unique issue/diff signature so intentional WIP never loops
  if (seenSignatures.includes(signature)) {
    allowStop();
    process.exit(0);
  }

  try {
    mkdirSync(dirname(statePath), { recursive: true });
    writeFileSync(
      statePath,
      JSON.stringify({ seen: [signature, ...seenSignatures].slice(0, 30) }),
      "utf8",
    );
  } catch {
    // Fail-open if scratch dir is read-only
  }

  const summary = verification.issues.slice(0, 3).join(" | ");
  process.stdout.write(
    `${JSON.stringify({
      decision: "continue",
      reason: `[OpenShield Knowledge Steward] Automatic check detected unsynchronized knowledge/docs: ${summary}. Review affected .agents/skills/ or docs/knowledge-log.md and run 'node .agents/scripts/verify-knowledge-sync.mjs' before completing the task.`,
    })}\n`,
  );
} catch {
  allowStop();
}
