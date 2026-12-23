import { readdirSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { isAlias, isMap, isScalar, isSeq, LineCounter, parseDocument } from "yaml";

const pinnedReference = /^[A-Za-z0-9_.-]+(?:\/[A-Za-z0-9_.-]+)+@[0-9a-f]{40}$/;
const versionComment = /^(?:[ \t]*,)?[ \t]+# v\d+(?:\.\d+)*(?:[-+][A-Za-z0-9.]+)?$/;
const scheduleIntervals = ["daily", "weekly", "monthly"];

function readConfiguration(path, problems) {
  let source;
  try {
    source = readFileSync(path, "utf8");
  } catch (error) {
    problems.push(`${path}: cannot read configuration (${error.message})`);
    return null;
  }

  const lines = new LineCounter();
  const document = parseDocument(source, { lineCounter: lines, prettyErrors: false });
  function location(offset) {
    return offset === undefined ? path : `${path}:${lines.linePos(offset).line}`;
  }
  const yamlProblems = [...document.errors, ...document.warnings];
  if (yamlProblems.length > 0) {
    for (const problem of yamlProblems) {
      problems.push(`${location(problem.pos[0])}: invalid YAML: ${problem.message}`);
    }
    return null;
  }

  return {
    contents: document.contents,
    source,
    lines,
    report(node, rule) {
      problems.push(`${location(node?.range?.[0])}: ${rule}`);
    },
  };
}

// Aliases repeat the anchored node, so an alias key sets whatever property
// the anchored key named. Lookups by a written-out key miss it, so keys at
// inspected positions must be written out.
function rejectAliasKeys(map, report, field) {
  for (const { key } of map.items) {
    if (isAlias(key)) report(key, `${field} keys must be written out, not aliases`);
  }
}

function checkReference({ source, lines, report }, reference, field) {
  if (!isScalar(reference) || typeof reference.value !== "string") {
    report(reference, `${field} must be a single-line string`);
    return;
  }

  const [start, end] = reference.range;
  if (lines.linePos(start).line !== lines.linePos(end).line) {
    report(reference, `${field} must be a single-line string`);
    return;
  }
  if (!pinnedReference.test(reference.value)) {
    report(reference, `${field} must use owner/repository[/path]@ followed by a 40-character lowercase commit SHA`);
  }
  const trailingSource = source.slice(end).split("\n", 1)[0].trimEnd();
  if (!versionComment.test(trailingSource)) {
    report(reference, `${field} must have a same-line version-tag comment such as # v1.2.3`);
  }
}

function checkWorkflow(path, problems) {
  const config = readConfiguration(path, problems);
  if (!config) return 0;
  const { contents, report } = config;
  if (isMap(contents)) rejectAliasKeys(contents, report, "workflow");
  const jobs = isMap(contents) && contents.get("jobs", true);
  if (!isMap(jobs)) {
    report(jobs || contents, "expected a workflow mapping with a jobs mapping");
    return 0;
  }
  rejectAliasKeys(jobs, report, "jobs");

  let references = 0;
  for (const { key, value: job } of jobs.items) {
    const jobField = `jobs.${key}`;
    if (!isMap(job)) {
      report(job ?? key, `${jobField} must be a mapping`);
      continue;
    }
    rejectAliasKeys(job, report, jobField);
    if (job.has("uses")) {
      checkReference(config, job.get("uses", true), `${jobField}.uses`);
      references += 1;
    }
    if (!job.has("steps")) continue;

    const steps = job.get("steps", true);
    if (!isSeq(steps)) {
      report(steps ?? job, `${jobField}.steps must be a sequence`);
      continue;
    }
    for (const [index, step] of steps.items.entries()) {
      const stepField = `${jobField}.steps[${index}]`;
      if (!isMap(step)) {
        report(step ?? steps, `${stepField} must be a mapping`);
        continue;
      }
      rejectAliasKeys(step, report, stepField);
      if (step.has("uses")) {
        checkReference(config, step.get("uses", true), `${stepField}.uses`);
        references += 1;
      }
    }
  }
  return references;
}

function checkDependabot(path, problems) {
  const config = readConfiguration(path, problems);
  if (!config) return;
  const { contents, report } = config;
  if (!isMap(contents)) {
    report(contents, "expected a Dependabot configuration mapping");
    return;
  }
  rejectAliasKeys(contents, report, "Dependabot configuration");

  const version = contents.get("version", true);
  if (version?.value !== 2) {
    report(version ?? contents, "Dependabot version must be 2");
  }
  const updates = contents.get("updates", true);
  if (!isSeq(updates)) {
    report(updates ?? contents, "Dependabot updates must be a sequence");
    return;
  }
  let updatesActions = false;
  for (const entry of updates.items) {
    if (!isMap(entry)) {
      report(entry ?? updates, "each Dependabot update entry must be a mapping");
      continue;
    }
    rejectAliasKeys(entry, report, "Dependabot update entry");
    if (entry.get("package-ecosystem") !== "github-actions" || entry.get("directory") !== "/") continue;

    const schedule = entry.get("schedule", true);
    if (isMap(schedule)) rejectAliasKeys(schedule, report, "Dependabot schedule");
    if (isMap(schedule) && scheduleIntervals.includes(schedule.get("interval"))) updatesActions = true;
  }
  if (!updatesActions) {
    report(updates, "one Dependabot update entry must set package-ecosystem: github-actions, directory: /, and schedule.interval: daily, weekly, or monthly");
  }
}

function runCheck(args) {
  if (args.length > 1) {
    console.error("Usage: node scripts/action-pins.mjs [github-directory]");
    return 1;
  }
  const githubDirectory = args.length === 0
    ? fileURLToPath(new URL("../.github/", import.meta.url))
    : resolve(args[0]);
  const workflowsDirectory = join(githubDirectory, "workflows");
  const problems = [];
  let workflows = [];
  try {
    workflows = readdirSync(workflowsDirectory, { withFileTypes: true })
      .filter((entry) => entry.isFile() || entry.isSymbolicLink())
      .map((entry) => entry.name)
      .filter((name) => name.endsWith(".yml") || name.endsWith(".yaml"))
      .sort();
  } catch (error) {
    problems.push(`${workflowsDirectory}: cannot list workflows (${error.message})`);
  }

  let references = 0;
  for (const workflow of workflows) {
    references += checkWorkflow(join(workflowsDirectory, workflow), problems);
  }
  if (problems.length === 0) {
    if (workflows.length === 0) problems.push(`${workflowsDirectory}: no .yml or .yaml workflow files found`);
    else if (references === 0) problems.push(`${workflowsDirectory}: no workflow uses references found`);
  }
  checkDependabot(join(githubDirectory, "dependabot.yml"), problems);

  if (problems.length > 0) {
    console.error(problems.join("\n"));
    return 1;
  }
  console.log(`Workflow action pin check passed (${workflows.length} workflows, ${references} references).`);
  return 0;
}

process.exitCode = runCheck(process.argv.slice(2));
