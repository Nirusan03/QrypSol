import chalk from 'chalk';
import type { HardenRun } from '../engine/iac/index.js';
import { IAC_RULES, type IacFormat, type IacRuleId, RULE_FORMATS } from '../engine/rules/iac-catalog.js';
import { stripControl } from '../engine/text.js';
import type { Finding } from '../engine/types.js';
import { color, command, headline, INDENT, paragraph, remark, severitySummary, symbols, textWidth } from '../ui/terminal.js';

const MAX_PLACES = 10;
const MAX_EXAMPLES = 4;

const PASSED: Record<IacRuleId, string> = {
  'iac/privileged-container': 'No privileged containers',
  'iac/docker-socket': 'No container can control the container runtime',
  'iac/hardcoded-secret': 'No credentials in deployment config',
  'iac/open-ingress': 'No port is open to every address',
  'iac/container-root': 'Containers do not run as root',
  'iac/host-network': 'No container shares the host network',
  'iac/host-namespace': 'No container shares host processes or memory',
  'iac/dangerous-capability': 'No powerful kernel capabilities added',
  'iac/unencrypted-storage': 'Storage is encrypted at rest',
  'iac/public-storage': 'No public buckets',
  'iac/public-database': 'No public databases',
};

const FORMAT_NAMES: Record<IacFormat, [one: string, many: string]> = {
  Dockerfile: ['Dockerfile', 'Dockerfiles'],
  'Docker Compose': ['Compose file', 'Compose files'],
  Kubernetes: ['Kubernetes manifest', 'Kubernetes manifests'],
  Terraform: ['Terraform file', 'Terraform files'],
};

const plural = (count: number, [one, many]: readonly [string, string]): string => `${count} ${count === 1 ? one : many}`;

const place = ({ file, line }: Finding): string => `${file}:${line}`;

/** Comments in a snippet explain it. The rest is meant to be copied. */
const paint = (line: string): string => (/^\s*#/.test(line) ? chalk.dim(line) : color.good(line));

function failedCheck(ruleId: IacRuleId, findings: readonly Finding[], width: number): string[] {
  const worst = findings[0] as Finding;
  const out = [headline(worst.severity, worst.title, ruleId, width)];
  const shown = findings.slice(0, MAX_PLACES);
  const column = Math.min(48, Math.max(...shown.map((finding) => place(finding).length)));
  for (const finding of shown) {
    const severity = finding.severity === worst.severity ? '' : chalk.dim(` (${finding.severity.toLowerCase()})`);
    out.push(`${INDENT}${color.brand(place(finding).padEnd(column))}  ${finding.subject ?? ''}${severity}`);
  }
  if (findings.length > shown.length) out.push(chalk.dim(`${INDENT}and ${findings.length - shown.length} more`));
  out.push('', paragraph(worst.why, width));

  // One snippet per place, without repeating identical ones.
  const examples = new Map<string, Finding>();
  for (const finding of findings) if (finding.example && !examples.has(finding.example)) examples.set(finding.example, finding);
  for (const [example, finding] of [...examples].slice(0, MAX_EXAMPLES)) {
    out.push('', `${INDENT}${chalk.bold('Fix')} ${chalk.dim(`for ${place(finding)}`)}`, ...example.split('\n').map((line) => `${INDENT}  ${paint(line)}`));
  }
  if (examples.size > MAX_EXAMPLES) out.push('', chalk.dim(`${INDENT}Fix the other ${examples.size - MAX_EXAMPLES} the same way.`));
  return [...out, ''];
}

export function renderChecklist(run: HardenRun, columns?: number): string {
  const width = textWidth(columns);
  const formats = Object.entries(run.formats) as [IacFormat, number][];
  const target = stripControl(run.target);
  if (formats.length === 0) return `${chalk.bold('Nothing to check in')} ${target}. No Dockerfiles, Compose files, Kubernetes manifests or Terraform files were found.`;

  const out = [`${chalk.bold('Checked')} ${target} ${chalk.dim(`(${formats.map(([format, count]) => plural(count, FORMAT_NAMES[format])).join(', ')}, ${(run.durationMs / 1000).toFixed(2)}s)`)}`, ''];
  const byRule = new Map<string, Finding[]>();
  // Findings arrive sorted by severity, so the first rule holds the worst one.
  for (const finding of run.findings) {
    const group = byRule.get(finding.ruleId);
    if (group) group.push(finding);
    else byRule.set(finding.ruleId, [finding]);
  }
  for (const [ruleId, findings] of byRule) out.push(...failedCheck(ruleId as IacRuleId, findings, width));

  const rules = (Object.keys(IAC_RULES) as IacRuleId[]).filter((rule) => !run.disabledRules.includes(rule));
  const applicable = rules.filter((rule) => RULE_FORMATS[rule].some((format) => run.formats[format]));
  const passed = applicable.filter((rule) => !byRule.has(rule));
  for (const rule of passed) out.push(`${color.good(symbols.ok)} ${PASSED[rule]}`);
  if (passed.length > 0) out.push('');

  const summary = severitySummary(run.findings);
  out.push(`${chalk.bold(`${passed.length} of ${applicable.length} checks passed.`)}${summary ? ` ${plural(run.findings.length, ['finding', 'findings'])}: ${summary}.` : ''}`);
  const [first] = run.findings;
  if (first) out.push(`To learn what a finding means: ${chalk.bold(command(`explain ${first.ruleId}`))}`);

  const notes: string[] = [];
  if (run.suppressed > 0) notes.push(`${plural(run.suppressed, ['finding is', 'findings are'])} hidden by qrypsol-ignore comments.`);
  if (run.excluded > 0) notes.push(`${plural(run.excluded, ['file or folder was', 'files or folders were'])} excluded by this project's settings.`);
  if (run.disabledRules.length > 0) notes.push(`Turned off in .qrypsolrc.json: ${run.disabledRules.join(', ')}.`);
  if (run.skippedLarge > 0) notes.push(`Skipped ${plural(run.skippedLarge, ['file', 'files'])} larger than 2 MB.`);
  return [...out, ...notes.map((note) => remark(note, width))].join('\n');
}
