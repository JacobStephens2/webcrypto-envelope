import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const githubDirectory = fileURLToPath(new URL("../.github/", import.meta.url));
const workflowsDirectory = join(githubDirectory, "workflows");

// Named actions that must stay pinned, so a scanner that matches nothing cannot pass.
const requiredActions = {
  "ci.yml": ["actions/checkout", "actions/setup-node"],
  "release.yml": ["actions/checkout", "actions/setup-node", "softprops/action-gh-release"],
  "scorecard.yml": ["actions/checkout", "ossf/scorecard-action", "github/codeql-action/upload-sarif"],
};

const pinnedUse = /^uses:\s+([A-Za-z0-9_.-]+(?:\/[A-Za-z0-9_.-]+)+)@([0-9a-f]{40}) # (v\d+(?:\.\d+)*(?:[-+][A-Za-z0-9.]+)?)$/;

function actionUse(line) {
  const trimmed = line.trim();
  if (trimmed === "" || trimmed.startsWith("#")) return null;
  const statement = trimmed.startsWith("- ") ? trimmed.slice(2).trim() : trimmed;
  if (!statement.startsWith("uses:")) return null;
  return statement;
}

test("every workflow action is pinned to a commit SHA with its tag in a trailing comment", () => {
  const files = readdirSync(workflowsDirectory)
    .filter((name) => name.endsWith(".yml") || name.endsWith(".yaml"))
    .sort();
  const problems = [];
  const seen = new Map();

  for (const file of Object.keys(requiredActions)) {
    assert.ok(files.includes(file), `missing ${file}`);
    seen.set(file, new Set());
  }

  for (const file of files) {
    const lines = readFileSync(join(workflowsDirectory, file), "utf8").split("\n");
    for (const [index, line] of lines.entries()) {
      const statement = actionUse(line);
      if (statement === null) continue;
      const match = pinnedUse.exec(statement);
      if (match === null) {
        problems.push(`${file}:${index + 1}: ${line.trim()}`);
        continue;
      }
      seen.get(file)?.add(match[1]);
    }
  }

  assert.deepEqual(problems, []);
  for (const [file, actions] of Object.entries(requiredActions)) {
    for (const action of actions) {
      assert.ok(seen.get(file).has(action), `${file} does not pin ${action}`);
    }
  }
});

function dependabotField(config, key) {
  const match = config.match(new RegExp(`^\\s*(?:-\\s+)?${key}:\\s*["']?([^"'\\s#]+)`, "m"));
  return match?.[1] ?? null;
}

test("dependabot updates the github-actions ecosystem", () => {
  const config = readFileSync(join(githubDirectory, "dependabot.yml"), "utf8");

  assert.equal(dependabotField(config, "version"), "2");
  assert.equal(dependabotField(config, "package-ecosystem"), "github-actions");
  assert.equal(dependabotField(config, "directory"), "/");
  assert.match(dependabotField(config, "interval") ?? "", /^(daily|weekly|monthly)$/);
});
