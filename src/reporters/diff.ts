import chalk from 'chalk';
import type { DiffRun } from '../diff/diff.js';
import { stripControl } from '../engine/text.js';
import { color, command, remark, severitySummary, symbols, textWidth } from '../ui/terminal.js';
import { describeFinding } from './guard.js';
import { coverageNotes } from './notes.js';
import { reportList, type WrittenReport } from './terminal.js';

const MAX_SHOWN = 50;

export function renderDiff(run: DiffRun, reports: readonly WrittenReport[], columns = process.stdout.columns): string {
  const width = textWidth(columns);
  const { findings, coverage, base } = run;
  const files = coverage.filesScanned === 1 ? '1 changed file' : `${coverage.filesScanned} changed files`;
  const commit = base.commit ? ` ${chalk.dim(base.commit.slice(0, 10))}` : '';
  const out = [`${chalk.bold('Compared with')} ${stripControl(base.name)}${commit} ${chalk.dim(`(${files}, ${(run.durationMs / 1000).toFixed(2)}s)`)}`, ''];
  for (const finding of findings.slice(0, MAX_SHOWN)) out.push(...describeFinding(finding, width), '');
  if (findings.length > MAX_SHOWN) out.push(`  and ${findings.length - MAX_SHOWN} more. Write the reports with --output to see all of them.`, '');

  const [first] = findings;
  if (first) out.push(`${chalk.bold(`${findings.length} new ${findings.length === 1 ? 'finding' : 'findings'}`)}: ${severitySummary(findings)}.`, `To learn what a finding means: ${chalk.bold(command(`explain ${first.ruleId}`))}`);
  else if (coverage.filesScanned === 0) out.push('There are no changed files to check.');
  else out.push(`${color.good(symbols.ok)} The changes bring in no new findings.`);

  // The first note says what this output already does.
  const notes = coverageNotes(run).filter((note) => !note.startsWith('Only changes since') && coverage.filesScanned > 0);
  if (notes.length > 0) out.push('', ...notes.map((note) => remark(note, width)));
  if (reports.length > 0) out.push('', reportList(reports));
  return out.join('\n');
}
