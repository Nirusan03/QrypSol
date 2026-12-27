import chalk from 'chalk';
import { stripControl } from '../engine/text.js';
import type { Finding } from '../engine/types.js';
import type { GuardResult } from '../guard/check.js';
import { SEVERITY_COLOR } from './terminal.js';

const MAX_SHOWN = 10;

const clean = (text: string): string => stripControl(text).replace(/\s+/g, ' ').trim();
const place = ({ file, line }: Finding): string => `${clean(file)}:${line}`;

/** One finding with its place, code and replacement. */
export function describeFinding(finding: Finding): string[] {
  const { snippet } = finding;
  const code = clean(snippet.lines[snippet.highlight - snippet.startLine] ?? '').slice(0, 100);
  return [
    `  ${SEVERITY_COLOR[finding.severity](finding.severity)} ${chalk.bold(finding.title)}${finding.subject ? ` (${clean(finding.subject)})` : ''}  ${chalk.dim(finding.ruleId)}`,
    `    ${chalk.cyan(place(finding))}  ${chalk.dim(code)}`,
    ...(finding.replacement ? [`    Move to ${finding.replacement}.`] : []),
  ];
}

const plural = (count: number, noun: string): string => `${count} ${noun}${count === 1 ? '' : 's'}`;

export function renderGuard({ files, blocking, warnings, skippedLarge }: GuardResult): string {
  const out: string[] = [];
  if (blocking.length > 0) {
    out.push(`${chalk.red.bold('✗ QrypSol stopped this commit.')} ${plural(blocking.length, 'problem')} in the staged files:`, '');
    for (const finding of blocking.slice(0, MAX_SHOWN)) out.push(...describeFinding(finding), '');
    if (blocking.length > MAX_SHOWN) out.push(`  and ${blocking.length - MAX_SHOWN} more. Run qrypsol scan . for the full list.`, '');
    const rule = blocking[0]?.ruleId ?? '';
    if (blocking.some(({ ruleId }) => ruleId.startsWith('secret/'))) out.push('Move secrets to environment variables, then stage the file again. A real key that was ever pushed has to be replaced too.');
    out.push(
      `False alarm? Add a comment with ${chalk.bold(`qrypsol-ignore ${rule}`)} on the line above.`,
      `To commit anyway: ${chalk.bold('git commit --no-verify')}`,
    );
  } else {
    out.push(`${chalk.green('✓')} QrypSol found nothing to stop in ${plural(files, 'staged file')}.`);
  }
  if (warnings.length > 0) {
    const places = warnings.slice(0, 3).map(place).join(', ');
    out.push(chalk.yellow(`! Possible ${warnings.length === 1 ? 'secret' : 'secrets'} at ${places}${warnings.length > 3 ? ` and ${warnings.length - 3} more places` : ''}. Not blocked, but check ${warnings.length === 1 ? 'it' : 'them'}.`));
  }
  if (skippedLarge.length > 0) out.push(chalk.yellow(`! Not checked, because larger than 2 MB: ${skippedLarge.slice(0, 3).map(clean).join(', ')}${skippedLarge.length > 3 ? ` and ${skippedLarge.length - 3} more` : ''}.`));
  return out.join('\n');
}
