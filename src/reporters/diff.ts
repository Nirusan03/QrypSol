import chalk from 'chalk';
import type { DiffRun } from '../diff/diff.js';
import { stripControl } from '../engine/text.js';
import { SEVERITIES } from '../engine/types.js';
import { describeFinding } from './guard.js';
import { coverageNotes } from './notes.js';
import { reportList, type WrittenReport } from './terminal.js';

const MAX_SHOWN = 50;

export function renderDiff(run: DiffRun, reports: readonly WrittenReport[]): string {
  const { findings, coverage, base } = run;
  const files = coverage.filesScanned === 1 ? '1 changed file' : `${coverage.filesScanned} changed files`;
  const commit = base.commit ? ` ${chalk.dim(base.commit.slice(0, 10))}` : '';
  const out = [`${chalk.bold('Compared with')} ${stripControl(base.name)}${commit} ${chalk.dim(`(${files}, ${(run.durationMs / 1000).toFixed(2)}s)`)}`, ''];
  for (const finding of findings.slice(0, MAX_SHOWN)) out.push(...describeFinding(finding), '');
  if (findings.length > MAX_SHOWN) out.push(`  and ${findings.length - MAX_SHOWN} more. Write the reports with --output to see all of them.`, '');

  const counts = SEVERITIES.map((severity) => [severity, findings.filter((finding) => finding.severity === severity).length] as const).filter(([, count]) => count > 0);
  if (findings.length > 0) out.push(`${chalk.bold(`${findings.length} new ${findings.length === 1 ? 'finding' : 'findings'}`)}: ${counts.map(([severity, count]) => `${count} ${severity.toLowerCase()}`).join(', ')}.`);
  else if (coverage.filesScanned === 0) out.push('There are no changed files to check.');
  else out.push(`${chalk.green('✓')} The changes bring in no new findings.`);

  // The first note says what this output already does.
  const notes = coverageNotes(run).filter((note) => !note.startsWith('Only changes since') && coverage.filesScanned > 0);
  if (notes.length > 0) out.push('', ...notes.map((note) => chalk.yellow(`! ${note}`)));
  if (reports.length > 0) out.push('', reportList(reports));
  return out.join('\n');
}
