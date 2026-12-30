import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const command = fileURLToPath(new URL("./action-pins.mjs", import.meta.url));
const sha = "0123456789abcdef0123456789abcdef01234567";
const stepWorkflow = `jobs:
  verify:
    steps:
      - uses: example/tools/check@${sha} # v2.1.0
`;
const shellWorkflow = `jobs:
  verify:
    steps:
      - run: |
          uses: example/printed-text@main
`;
const dependabotConfig = `version: 2
updates:
  - package-ecosystem: github-actions
    directory: /
    schedule:
      interval: weekly
`;

function runCheck(t, {
  workflows = { "steps.yml": stepWorkflow },
  dependabot = dependabotConfig,
  args = ["github"],
} = {}) {
  const directory = mkdtempSync(join(tmpdir(), "action-pins-"));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const github = join(directory, "github");
  const workflowDirectory = join(github, "workflows");
  mkdirSync(workflowDirectory, { recursive: true });
  for (const [filename, source] of Object.entries(workflows)) {
    writeFileSync(join(workflowDirectory, filename), source);
  }
  if (dependabot !== null) writeFileSync(join(github, "dependabot.yml"), dependabot);

  const result = spawnSync(process.execPath, [command, ...args], { cwd: directory, encoding: "utf8" });
  assert.ifError(result.error);
  return { ...result, github: realpathSync(github) };
}

function assertFailure(result, diagnostic) {
  assert.equal(result.status, 1, result.stderr);
  assert.equal(result.stdout, "");
  assert.match(result.stderr, diagnostic);
}

function assertDiagnostics(result, expected) {
  assert.equal(result.status, 1, result.stderr);
  assert.equal(result.stdout, "");
  assert.equal(result.stderr, expected.map((line) => join(result.github, line) + "\n").join(""));
}

test("checks step actions and reusable workflow jobs in a caller-relative directory", (t) => {
  const result = runCheck(t, {
    workflows: {
      "steps.yml": stepWorkflow,
      "reuse.yaml": `jobs:
  reuse:
    uses: "example/team/.github/workflows/test.yml@${sha}" # v3.0.0-rc.1
`,
      "shell.yml": shellWorkflow,
      "notes.txt": "not YAML used by GitHub Actions",
    },
  });

  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.stderr, "");
  assert.match(result.stdout, /3 workflows, 2 references/);
});

test("accepts a same-line version tag after a flow mapping comma", (t) => {
  const result = runCheck(t, {
    workflows: {
      "flow.yml": `name: Flow style
on: workflow_dispatch
jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - { uses: example/tools/check@${sha}, # v2.1.0
          name: Check }
`,
    },
  });

  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.stderr, "");
});

test("reports invalid pins and missing same-line tags in filename order", (t) => {
  const result = runCheck(t, {
    workflows: {
      "z-last.yaml": stepWorkflow.replace(" # v2.1.0", "\n        # v2.1.0"),
      "a-first.yml": stepWorkflow.replace(sha, sha.toUpperCase()),
    },
  });

  assertFailure(result, /a-first\.yml:4: .*40-character lowercase commit SHA\n.*z-last\.yaml:4: .*same-line version-tag comment/);
});

test("rejects malformed workflow YAML with its source location", (t) => {
  const result = runCheck(t, { workflows: { "broken.yml": "jobs: [broken" } });

  assertFailure(result, /broken\.yml:1: invalid YAML/);
});

test("rejects a reference with an unsupported YAML tag", (t) => {
  const result = runCheck(t, {
    workflows: {
      "tag.yml": `name: Invalid tag
on: workflow_dispatch
jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - uses: !unsupported example/tools/check@${sha} # v2.1.0
`,
    },
  });

  assertFailure(result, /tag\.yml:7: invalid YAML: Unresolved tag: !unsupported/);
});

test("reports one workflow mapping diagnostic at the root or the invalid jobs field", (t) => {
  const result = runCheck(t, {
    workflows: {
      "absent.yml": "# missing jobs\nname: Build\n",
      "invalid.yml": "name: Build\njobs:\n  - verify\n",
      "root.yml": "# invalid root\n- verify\n",
    },
  });

  assertDiagnostics(result, [
    "workflows/absent.yml:2: expected a workflow mapping with a jobs mapping",
    "workflows/invalid.yml:3: expected a workflow mapping with a jobs mapping",
    "workflows/root.yml:2: expected a workflow mapping with a jobs mapping",
  ]);
});

test("reports workflow alias keys before checking written-out fields and later siblings", (t) => {
  const result = runCheck(t, {
    workflows: {
      "aliases.yml": `name: &key hidden
on: &event push
*key : ignored
jobs:
  *key : {}
  verify:
    *key : ignored
    uses: example/reuse@main # v1
    *event : ignored
    steps:
      - *key : ignored
        uses: example/check@${sha}
  later: false
`,
    },
  });

  assertDiagnostics(result, [
    "workflows/aliases.yml:3: workflow keys must be written out, not aliases",
    "workflows/aliases.yml:5: jobs keys must be written out, not aliases",
    "workflows/aliases.yml:7: jobs.verify keys must be written out, not aliases",
    "workflows/aliases.yml:9: jobs.verify keys must be written out, not aliases",
    "workflows/aliases.yml:8: jobs.verify.uses must use owner/repository[/path]@ followed by a 40-character lowercase commit SHA",
    "workflows/aliases.yml:11: jobs.verify.steps[0] keys must be written out, not aliases",
    "workflows/aliases.yml:12: jobs.verify.steps[0].uses must have a same-line version-tag comment such as # v1.2.3",
    "workflows/aliases.yml:13: jobs.later must be a mapping",
  ]);
});

test("continues after malformed jobs and steps and locates empty entries", (t) => {
  const result = runCheck(t, {
    workflows: {
      "entries.yml": `jobs:
  empty:
  verify:
    steps:
      - run: echo hello
      -
      - false
      - uses: example/check@main # v1
`,
    },
  });

  assertDiagnostics(result, [
    "workflows/entries.yml:2: jobs.empty must be a mapping",
    "workflows/entries.yml:6: jobs.verify.steps[1] must be a mapping",
    "workflows/entries.yml:7: jobs.verify.steps[2] must be a mapping",
    "workflows/entries.yml:8: jobs.verify.steps[3].uses must use owner/repository[/path]@ followed by a 40-character lowercase commit SHA",
  ]);
});

test("rejects a steps key written as an alias", (t) => {
  const result = runCheck(t, {
    workflows: {
      "steps.yml": `name: Invalid alias key
on: workflow_dispatch
jobs:
  pinned:
    runs-on: ubuntu-latest
    &steps_key steps:
      - uses: example/tools/check@${sha} # v2.1.0
  hidden:
    runs-on: ubuntu-latest
    *steps_key :
      - uses: example/tools/check@main
`,
    },
  });

  assertFailure(result, /steps\.yml:10: jobs\.hidden keys must be written out, not aliases/);
});

test("rejects a uses key written as an alias", (t) => {
  const result = runCheck(t, {
    workflows: {
      "steps.yml": `name: Invalid alias key
on: workflow_dispatch
jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - ? &uses_key uses
        : example/tools/check@${sha} # v2.1.0
      - ? *uses_key
        : example/tools/check@main
`,
    },
  });

  assertFailure(result, /steps\.yml:9: .*steps\[1\] keys must be written out, not aliases/);
});

test("rejects a steps value that is an alias", (t) => {
  const result = runCheck(t, {
    workflows: {
      "steps.yml": stepWorkflow.replace("steps:", "steps: &original") + "  copy:\n    steps: *original\n",
    },
  });

  assertFailure(result, /steps\.yml:6: jobs\.copy\.steps must be a sequence/);
});

test("rejects a reference spread across more than one source line", (t) => {
  const result = runCheck(t, {
    workflows: { "steps.yml": stepWorkflow.replace("uses: ", "uses: >-\n          ") },
  });

  assertFailure(result, /steps\.yml:4: .*uses must be a single-line string/);
});

test("reports a missing workflows directory", (t) => {
  const result = runCheck(t, { args: ["absent"] });

  assertFailure(result, /absent[/\\]workflows: cannot list workflows .*ENOENT/);
});

test("fails when no workflow files were discovered", (t) => {
  const result = runCheck(t, { workflows: {} });

  assertFailure(result, /workflows: no \.yml or \.yaml workflow files found/);
});

test("fails when the workflow set has no action references", (t) => {
  const result = runCheck(t, { workflows: { "shell.yml": shellWorkflow } });

  assertFailure(result, /workflows: no workflow uses references found/);
});

test("reports a malformed Dependabot root at the start of the sequence", (t) => {
  const result = runCheck(t, { dependabot: "# invalid root\n- version: 2\n" });

  assertDiagnostics(result, ["dependabot.yml:2: expected a Dependabot configuration mapping"]);
});

test("locates missing Dependabot fields at the root", (t) => {
  const result = runCheck(t, { dependabot: "# missing settings\n{}\n" });

  assertDiagnostics(result, [
    "dependabot.yml:2: Dependabot version must be 2",
    "dependabot.yml:2: Dependabot updates must be a sequence",
  ]);
});

test("reports Dependabot alias keys after a match and skips schedules outside the root Actions scope", (t) => {
  const result = runCheck(t, {
    dependabot: `version: 2
label: &key hidden
*key : ignored
updates:
  - package-ecosystem: github-actions
    directory: /
    schedule:
      interval: weekly
  - package-ecosystem: npm
    directory: /
    *key : ignored
    schedule:
      *key : ignored
  - package-ecosystem: github-actions
    directory: /frontend
    schedule:
      *key : ignored
  - package-ecosystem: github-actions
    directory: /
    *key : ignored
    schedule:
      *key : ignored
      interval: yearly
`,
  });

  assertDiagnostics(result, [
    "dependabot.yml:3: Dependabot configuration keys must be written out, not aliases",
    "dependabot.yml:11: Dependabot update entry keys must be written out, not aliases",
    "dependabot.yml:20: Dependabot update entry keys must be written out, not aliases",
    "dependabot.yml:22: Dependabot schedule keys must be written out, not aliases",
  ]);
});

test("accepts a matching Dependabot update after an unrelated entry", (t) => {
  const result = runCheck(t, {
    dependabot: `version: 2
updates:
  - package-ecosystem: npm
    directory: /frontend
    schedule:
      interval: yearly
  - package-ecosystem: github-actions
    directory: /
  - package-ecosystem: github-actions
    directory: /
    schedule: weekly
  - package-ecosystem: github-actions
    directory: /
    schedule:
      interval: monthly
`,
  });

  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.stderr, "");
});

test("requires one Dependabot update entry to satisfy all three settings", (t) => {
  const result = runCheck(t, {
    dependabot: `version: 2
updates:
  - package-ecosystem: github-actions
    directory: /
  - package-ecosystem: npm
    directory: /
    schedule:
      interval: weekly
`,
  });

  assertFailure(result, /dependabot\.yml:3: one Dependabot update entry must set .*github-actions.*directory: \/.*schedule\.interval/);
});

test("continues to a qualifying Dependabot update after malformed entries", (t) => {
  const result = runCheck(t, {
    dependabot: `version: 2
updates:
  - false
  -
  - package-ecosystem: github-actions
    directory: /
    schedule:
      interval: weekly
`,
  });

  assertDiagnostics(result, [
    "dependabot.yml:3: each Dependabot update entry must be a mapping",
    "dependabot.yml:4: each Dependabot update entry must be a mapping",
  ]);
});

test("requires Dependabot configuration version 2", (t) => {
  const result = runCheck(t, { dependabot: dependabotConfig.replace("version: 2", "version: 1") });

  assertFailure(result, /dependabot\.yml:1: Dependabot version must be 2/);
});

test("reports a missing Dependabot file", (t) => {
  const result = runCheck(t, { dependabot: null });

  assertFailure(result, /dependabot\.yml: cannot read configuration .*ENOENT/);
});

test("rejects extra arguments with usage guidance", (t) => {
  const result = runCheck(t, { args: ["github", "extra"] });

  assertFailure(result, /Usage: node scripts\/action-pins\.mjs \[github-directory\]/);
});
