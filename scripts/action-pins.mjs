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

  function report(node, rule) {
    problems.push(`${location(node?.range?.[0])}: ${rule}`);
  }

  function inspectMapping(node, field, diagnostic, fallback) {
    if (!isMap(node)) {
      if (diagnostic) report(node ?? fallback, diagnostic);
      return null;
    }
    // Lookups by a written-out key miss aliases, even when the anchor names that key.
    for (const { key } of node.items) {
      if (isAlias(key)) report(key, `${field} keys must be written out, not aliases`);
    }
    return node;
  }

  return { contents: document.contents, source, lines, report, inspectMapping };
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
  const { contents, inspectMapping, report } = config;
  const mappingDiagnostic = "expected a workflow mapping with a jobs mapping";
  const workflow = inspectMapping(contents, "workflow", mappingDiagnostic);
  if (!workflow) return 0;
  const jobs = inspectMapping(workflow.get("jobs", true), "jobs", mappingDiagnostic, workflow);
  if (!jobs) return 0;

  let references = 0;
  for (const { key, value } of jobs.items) {
    const jobField = `jobs.${key}`;
    const job = inspectMapping(value, jobField, `${jobField} must be a mapping`, key);
    if (!job) continue;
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
    for (const [index, item] of steps.items.entries()) {
      const stepField = `${jobField}.steps[${index}]`;
      const step = inspectMapping(item, stepField, `${stepField} must be a mapping`, steps);
      if (!step) continue;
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
  const { inspectMapping, report } = config;
  const root = inspectMapping(config.contents, "Dependabot configuration", "expected a Dependabot configuration mapping");
  if (!root) return;

  const version = root.get("version", true);
  if (version?.value !== 2) {
    report(version ?? root, "Dependabot version must be 2");
  }
  const updates = root.get("updates", true);
  if (!isSeq(updates)) {
    report(updates ?? root, "Dependabot updates must be a sequence");
    return;
  }
  let updatesActions = false;
  for (const item of updates.items) {
    const entry = inspectMapping(item, "Dependabot update entry", "each Dependabot update entry must be a mapping", updates);
    if (!entry) continue;
    if (entry.get("package-ecosystem") !== "github-actions" || entry.get("directory") !== "/") continue;

    const schedule = inspectMapping(entry.get("schedule", true), "Dependabot schedule");
    if (schedule && scheduleIntervals.includes(schedule.get("interval"))) updatesActions = true;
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
