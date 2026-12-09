import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";

function runPreflight() {
  const { version } = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
  const tag = process.env.TAG;
  const expected = `v${version}`;

  if (tag !== expected) {
    console.error(`Tag ${tag} does not match package.json version (expected ${expected}); refusing to publish`);
    return 1;
  }
  console.log(`Tag ${tag} matches package.json version ${version}`);

  const npm = spawnSync("npm", ["--version"], {
    encoding: "utf8",
    stdio: ["inherit", "pipe", "inherit"],
  });
  if (npm.error || npm.status !== 0) {
    const reason = npm.error?.message ?? npm.signal ?? `exit status ${npm.status}`;
    console.error(`npm --version failed: ${reason}`);
    return npm.status || 1;
  }

  const raw = npm.stdout.trim();
  const match = /^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$/.exec(raw);
  if (!match) {
    console.error(`Expected semver from npm --version, got: ${raw}`);
    return 1;
  }

  const minimumNpm = [11, 5, 1];
  const minimumVersion = minimumNpm.join(".");
  const components = match.slice(1, 4).map(Number);
  const prerelease = match[4];
  const comparison = components
    .map((component, index) => component - minimumNpm[index])
    .find((difference) => difference !== 0) ?? 0;
  if (comparison < 0 || (comparison === 0 && prerelease !== undefined)) {
    console.error(`npm >= ${minimumVersion} required for Trusted Publishing, got ${raw}`);
    return 1;
  }

  console.log(`npm ${raw} satisfies >= ${minimumVersion}`);
  return 0;
}

process.exitCode = runPreflight();
