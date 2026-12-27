import chalk, { type ChalkInstance } from 'chalk';
import Table from 'cli-table3';
import { type ControlStatus, type FrameworkResult, type Posture, POSTURE_NOTE } from '../compliance/posture.js';
import { SEVERITIES } from '../engine/types.js';
import { color, heading } from '../ui/terminal.js';

/** Words instead of colours alone, so the table also works in a log file. */
export const STATUS_WORD: Record<ControlStatus, string> = { pass: 'Pass', warn: 'Warn', fail: 'Fail', 'not-assessed': 'Not checked' };
const STATUS_COLOR: Record<ControlStatus, ChalkInstance> = { pass: color.good, warn: color.medium, fail: color.critical.bold, 'not-assessed': chalk.dim };

const statusText = (status: ControlStatus): string => STATUS_COLOR[status](STATUS_WORD[status].toUpperCase());

/** `3 pass, 1 warn, 2 fail`, without the parts that are zero. */
export const summaryText = ({ summary }: Pick<FrameworkResult, 'summary'>): string =>
  (['pass', 'warn', 'fail', 'not-assessed'] as const).flatMap((status) => (summary[status] > 0 ? [`${summary[status]} ${STATUS_WORD[status].toLowerCase()}`] : [])).join(', ');

function frameworkTable({ label, controls, ...framework }: FrameworkResult): string {
  const table = new Table({
    head: ['Control', 'Title', 'Result', 'Findings'].map((text) => chalk.bold(text)),
    colAligns: ['left', 'left', 'left', 'right'],
    colWidths: [20, 48, 14, 10],
    wordWrap: true,
    // Without lines between the rows, all four tables fit on one screen.
    chars: { mid: '', 'left-mid': '', 'mid-mid': '', 'right-mid': '' },
    style: { head: [], border: ['gray'] },
  });
  for (const { id, title, status, total } of controls) table.push([id, title, statusText(status), total === 0 ? chalk.dim('0') : String(total)]);
  return `${chalk.bold(label)}  ${chalk.dim(summaryText(framework))}\n${table.toString()}`;
}

/** One table per framework, with the rating of each control. */
export function renderPosture({ frameworks }: Posture): string {
  return [`${heading('Compliance')}\n${chalk.dim(POSTURE_NOTE)}`, ...frameworks.map(frameworkTable)].join('\n\n');
}

/** `2 critical, 5 high`, without the parts that are zero. */
export const severityText = (counts: Readonly<Record<(typeof SEVERITIES)[number], number>>): string =>
  SEVERITIES.flatMap((severity) => (counts[severity] > 0 ? [`${counts[severity]} ${severity.toLowerCase()}`] : [])).join(', ');
