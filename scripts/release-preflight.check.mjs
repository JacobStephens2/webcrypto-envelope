import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const preflight = fileURLToPath(new URL("./release-preflight.mjs", import.meta.url));
const { version } = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
const minimumNpmVersion = "11.5.1";

function runPreflight(t, { tag = `v${version}`, npmOutput = minimumNpmVersion, npmStatus = 0 } = {}) {
  const directory = mkdtempSync(join(tmpdir(), "release-preflight-"));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const npmArgs = join(directory, "npm-args");
  if (npmOutput !== null) {
    writeFileSync(join(directory, "npm"), `#!/bin/sh
printf '%s\\n' "$@" > "$NPM_ARGS"
printf '%s\\n' "$NPM_OUTPUT"
exit "$NPM_STATUS"
`, { mode: 0o700 });
  }

  const result = spawnSync(process.execPath, [preflight], {
    cwd: directory,
    encoding: "utf8",
    env: {
      PATH: directory,
      TAG: tag,
      NPM_ARGS: npmArgs,
      NPM_OUTPUT: npmOutput ?? "",
      NPM_STATUS: String(npmStatus),
    },
  });
  assert.ifError(result.error);
  return { ...result, npmArgs };
}

test("rejects a mismatched tag before invoking npm", (t) => {
  const result = runPreflight(t, { tag: version });

  assert.equal(result.status, 1);
  assert.equal(result.stdout, "");
  assert.equal(result.stderr, `Tag ${version} does not match package.json version (expected v${version}); refusing to publish\n`);
  assert.equal(existsSync(result.npmArgs), false);
});

test("accepts npm at the minimum version", (t) => {
  const result = runPreflight(t);

  assert.equal(result.status, 0);
  assert.equal(result.stderr, "");
  assert.equal(
    result.stdout,
    `Tag v${version} matches package.json version ${version}\nnpm ${minimumNpmVersion} satisfies >= ${minimumNpmVersion}\n`,
  );
  assert.equal(readFileSync(result.npmArgs, "utf8"), "--version\n");
});

for (const npmVersion of ["11.5.1+build", "11.5.2", "11.10.0", "12.0.0", "11.5.2-rc.1"]) {
  test(`accepts npm ${npmVersion}`, (t) => {
    const result = runPreflight(t, { npmOutput: npmVersion });

    assert.equal(result.status, 0);
    assert.equal(result.stderr, "");
    assert.ok(result.stdout.endsWith(`\nnpm ${npmVersion} satisfies >= ${minimumNpmVersion}\n`));
  });
}

test("trims whitespace from the npm version", (t) => {
  const result = runPreflight(t, { npmOutput: ` \t${minimumNpmVersion} \n` });

  assert.equal(result.status, 0);
  assert.equal(result.stderr, "");
  assert.ok(result.stdout.endsWith(`\nnpm ${minimumNpmVersion} satisfies >= ${minimumNpmVersion}\n`));
});

for (const npmVersion of ["10.99.99", "11.4.99", "11.5.0", "11.5.1-rc.1"]) {
  test(`rejects npm ${npmVersion}`, (t) => {
    const result = runPreflight(t, { npmOutput: npmVersion });

    assert.equal(result.status, 1);
    assert.equal(result.stderr, `npm >= ${minimumNpmVersion} required for Trusted Publishing, got ${npmVersion}\n`);
  });
}

test("rejects malformed npm version output", (t) => {
  const result = runPreflight(t, { npmOutput: "v11.5.1" });

  assert.equal(result.status, 1);
  assert.equal(result.stderr, "Expected semver from npm --version, got: v11.5.1\n");
});

test("fails when npm is unavailable", (t) => {
  const result = runPreflight(t, { npmOutput: null });

  assert.equal(result.status, 1);
  assert.match(result.stderr, /^npm --version failed: .*ENOENT/);
});

test("preserves npm's nonzero status even when npm prints an eligible version", (t) => {
  const result = runPreflight(t, { npmStatus: 42 });

  assert.equal(result.status, 42);
  assert.equal(result.stderr, "npm --version failed: exit status 42\n");
});
