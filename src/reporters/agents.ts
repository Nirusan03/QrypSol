import chalk from 'chalk';
import type { AgentRun } from '../engine/agent/index.js';
import { AGENT_FILE_KINDS, AGENT_RULE_KINDS, AGENT_RULES, type AgentRuleId } from '../engine/rules/agent-catalog.js';
import { stripControl } from '../engine/text.js';
import type { Finding } from '../engine/types.js';
import { color, command, headline, INDENT, paragraph, remark, severitySummary, symbols, textWidth, wrapText } from '../ui/terminal.js';

const MAX_PLACES = 8;

const PASSED: Record<AgentRuleId, string> = {
  'agent/tool-shell': 'No tool runs a shell command built from its input',
  'agent/tool-sql': 'No tool builds SQL from its input',
  'agent/tool-file-write': 'No tool writes files at an unchecked path',
  'agent/model-output-exec': 'No text from a model is run as code',
  'agent/prompt-injection': 'No outside text in a system prompt',
  'agent/shared-credential': 'No fixed or all-powerful keys',
  'agent/insecure-transport': 'No MCP server is open to the network',
  'agent/broad-access': 'No agent has a whole disk or a free shell',
};

export const plural = (count: number, one: string, many = `${one}s`): string => `${count} ${count === 1 ? one : many}`;

/** The line of code in question. Secrets in it are already masked. */
export const codeOf = ({ snippet }: Finding): string => (snippet.lines[snippet.highlight - snippet.startLine] ?? '').trim();

/** One kind of problem: every place with its code, then the reason and the steps. Shared with `qrypsol certs`. */
export function problemBlock(findings: readonly Finding[], width: number, { code = true } = {}): string[] {
  const worst = findings[0] as Finding;
  const out = [headline(worst.severity, worst.title, worst.ruleId, width)];
  for (const finding of findings.slice(0, MAX_PLACES)) {
    const severity = finding.severity === worst.severity ? '' : chalk.dim(` (${finding.severity.toLowerCase()})`);
    out.push(`${INDENT}${color.brand(`${finding.file}:${finding.line}`)}${severity}  ${wrapText(finding.subject ?? '', Math.max(30, width - INDENT.length - finding.file.length - 8), INDENT)}`);
    const text = codeOf(finding);
    if (code && text) out.push(`${INDENT}  ${chalk.dim(text.length > width - INDENT.length - 2 ? `${text.slice(0, width - INDENT.length - 3)}…` : text)}`);
  }
  if (findings.length > MAX_PLACES) out.push(chalk.dim(`${INDENT}and ${findings.length - MAX_PLACES} more`));
  out.push('', paragraph(worst.why, width), '');
  worst.fix.forEach((step, index) => out.push(`${INDENT}${color.brand.bold(String(index + 1))}  ${wrapText(step, width - INDENT.length - 3, `${INDENT}   `)}`));
  if (worst.replacement) out.push(`${INDENT}${chalk.bold('Move to')} ${color.good(wrapText(worst.replacement, width - INDENT.length - 8, INDENT))}`);
  return [...out, ''];
}

/** Findings of one rule together. They arrive sorted by severity, so the first rule holds the worst one. */
export function byRule(findings: readonly Finding[]): Map<string, Finding[]> {
  const groups = new Map<string, Finding[]>();
  for (const finding of findings) groups.set(finding.ruleId, [...(groups.get(finding.ruleId) ?? []), finding]);
  return groups;
}

export function settingsNotes({ suppressed, excluded, disabledRules, skippedLarge }: Pick<AgentRun, 'suppressed' | 'excluded' | 'disabledRules' | 'skippedLarge'>): string[] {
  return [
    ...(suppressed > 0 ? [`${plural(suppressed, 'finding is', 'findings are')} hidden by qrypsol-ignore comments.`] : []),
    ...(excluded > 0 ? [`${plural(excluded, 'file or folder was', 'files or folders were')} excluded by this project's settings.`] : []),
    ...(disabledRules.length > 0 ? [`Turned off in .qrypsolrc.json: ${disabledRules.join(', ')}.`] : []),
    ...(skippedLarge > 0 ? [`Skipped ${plural(skippedLarge, 'file')} larger than 2 MB.`] : []),
  ];
}

export function agentNotes(run: AgentRun): string[] {
  const [first] = run.parseFailures;
  return [
    ...(first ? [`Could not read ${stripControl(first)}${run.parseFailures.length > 1 ? ` and ${run.parseFailures.length - 1} more` : ''}, so the agents in there were not checked.`] : []),
    ...settingsNotes(run),
  ];
}

export function renderAgents(run: AgentRun, columns?: number): string {
  const width = textWidth(columns);
  const target = stripControl(run.target);
  const count = AGENT_FILE_KINDS.reduce((sum, kind) => sum + run.files[kind].length, 0);
  const notes = agentNotes(run).map((note) => remark(note, width));
  if (count === 0) {
    const text = `No AI agents, tools or MCP servers were found. QrypSol reads JavaScript, TypeScript and Python code that uses an agent package, and settings such as .cursor/mcp.json, claude_desktop_config.json and .claude/settings.json.`;
    return [`${chalk.bold('Nothing to check in')} ${target}.`, wrapText(text, width), ...(notes.length > 0 ? ['', ...notes] : [])].join('\n');
  }
  const parts = [run.files.code.length > 0 ? plural(run.files.code.length, 'file with agent code', 'files with agent code') : '', run.files.config.length > 0 ? plural(run.files.config.length, 'settings file') : ''].filter(Boolean);
  const out = [`${chalk.bold('Checked')} ${target} ${chalk.dim(`(${parts.join(', ')}, ${(run.durationMs / 1000).toFixed(2)}s)`)}`, ''];
  const groups = byRule(run.findings);
  for (const findings of groups.values()) out.push(...problemBlock(findings, width));

  const rules = (Object.keys(AGENT_RULES) as AgentRuleId[]).filter((rule) => !run.disabledRules.includes(rule) && AGENT_RULE_KINDS[rule].some((kind) => run.files[kind].length > 0));
  const passed = rules.filter((rule) => !groups.has(rule));
  for (const rule of passed) out.push(`${color.good(symbols.ok)} ${PASSED[rule]}`);
  if (passed.length > 0) out.push('');
  const summary = severitySummary(run.findings);
  out.push(`${chalk.bold(`${passed.length} of ${rules.length} checks passed.`)}${summary ? ` ${plural(run.findings.length, 'finding')}: ${summary}.` : ''}`);
  const [first] = run.findings;
  if (first) out.push(`To learn what a finding means: ${chalk.bold(command(`explain ${first.ruleId}`))}`);
  out.push(chalk.dim(wrapText('Values are followed inside one file. A tool that calls a function in another file needs a look of your own.', width)));
  return [...out, ...(notes.length > 0 ? ['', ...notes] : [])].join('\n');
}
