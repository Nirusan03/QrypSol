import chalk from 'chalk';
import { stripControl } from '../engine/text.js';
import type { HistoryFinding, HistoryRun } from '../history/scan.js';
import { color, command, heading, INDENT, remark, severitySummary, severityTag, symbols, textWidth, truncateStart, wrapText } from '../ui/terminal.js';
import { plural } from './agents.js';

const MAX_LISTED = 40;

/** The day is enough to find the commit, and the same in every time zone of the reader. */
const dayOf = (date: string): string => date.slice(0, 10);

function block(finding: HistoryFinding, width: number): string[] {
  const { severity, title, ruleId, subject, commit, file, line, code, status, currentFiles, commits } = finding;
  const where = status === 'current' ? `still in the newest commit, in ${currentFiles[0]}${currentFiles.length > 1 ? ` and ${plural(currentFiles.length - 1, 'more file')}` : ''}` : 'deleted later, but still in the history';
  return [
    `${severityTag(severity)}  ${chalk.bold(title)}  ${chalk.dim(ruleId)}`,
    `${INDENT}${color.brand(truncateStart(`${file}:${line}`, width - INDENT.length))}${subject ? `  ${subject}` : ''}`,
    `${INDENT}commit ${chalk.bold(commit.short)}, ${dayOf(commit.date)}, ${commit.author}${commits > 1 ? chalk.dim(`, and in ${plural(commits - 1, 'later commit')}`) : ''}`,
    `${INDENT}${status === 'current' ? color.critical(where) : color.medium(where)}`,
    ...(code ? [`${INDENT}${chalk.dim(code.length > width - INDENT.length ? `${code.slice(0, width - INDENT.length - 1)}…` : code)}`] : []),
    '',
  ];
}

export function historyNotes(run: HistoryRun): string[] {
  return [
    ...(run.available > run.commits ? [`Only the newest ${run.commits} of ${run.available} commits were read. Add --max-commits ${run.available} to read all of them.`] : []),
    ...(run.shallow ? ['This is a shallow clone, so older commits are missing here. Run git fetch --unshallow first to check them too.'] : []),
    ...(run.allBranches ? [] : ['Only the current branch was read. Add --all-branches for the others.']),
    ...(run.suppressed > 0 ? [`${plural(run.suppressed, 'finding is', 'findings are')} hidden by qrypsol-ignore comments.`] : []),
    ...(run.excluded > 0 ? [`${plural(run.excluded, 'file was', 'files were')} excluded by this project's settings.`] : []),
    ...(run.disabledRules.length > 0 ? [`Turned off in .qrypsolrc.json: ${run.disabledRules.join(', ')}.`] : []),
    ...(run.skippedLarge > 0 ? [`Skipped ${plural(run.skippedLarge, 'file')} with more than 2 MB of changes in one commit.`] : []),
  ];
}

export function renderHistory(run: HistoryRun, columns?: number): string {
  const width = textWidth(columns);
  const deleted = run.findings.filter(({ status }) => status === 'deleted').length;
  const range = `${plural(run.commits, 'commit')}${run.since === undefined ? '' : ` since ${stripControl(run.since)}`}${run.allBranches ? ' on all branches' : ''}`;
  const out = [`${chalk.bold('Checked')} the history of ${stripControl(run.target)} ${chalk.dim(`(${range}, ${(run.durationMs / 1000).toFixed(2)}s)`)}`, ''];
  for (const finding of run.findings.slice(0, MAX_LISTED)) out.push(...block(finding, width));
  if (run.findings.length > MAX_LISTED) out.push(chalk.dim(`and ${run.findings.length - MAX_LISTED} more`), '');

  if (run.commits === 0) out.push('No commits are in this range.');
  else if (run.findings.length === 0) out.push(`${color.good(symbols.ok)} No secrets in these commits.`);
  else {
    out.push(`${chalk.bold(plural(run.findings.length, 'secret'))}: ${severitySummary(run.findings)}. ${deleted} deleted but still in the history, ${run.findings.length - deleted} still in the newest commit.`);
    out.push(
      '',
      heading('What to do'),
      ...[
        'Replace every secret at the service that issued it. That is the only step that makes the old one useless.',
        'Then take the ones that are still there out of the code, and load them from the environment.',
        'Rewriting the history, for example with git filter-repo, is optional. Copies of the repository and forks keep the old commits, so it never replaces the first step.',
      ].map((text, index) => `  ${color.brand.bold(String(index + 1))}  ${wrapText(text, width - 5, '     ')}`),
      '',
      `To stop the next one before it is committed: ${chalk.bold(command('guard install'))}`,
    );
  }
  const notes = historyNotes(run);
  return [...out, ...(notes.length > 0 ? ['', ...notes.map((note) => remark(note, width))] : [])].join('\n');
}
