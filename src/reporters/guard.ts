import chalk from 'chalk';
import { stripControl } from '../engine/text.js';
import type { Finding } from '../engine/types.js';
import type { GuardResult } from '../guard/check.js';
import { color, command, headline, INDENT, paragraph, remark, symbols, textWidth, wrapText } from '../ui/terminal.js';

const MAX_SHOWN = 10;

const clean = (text: string): string => stripControl(text).replace(/\s+/g, ' ').trim();
const place = ({ file, line }: Finding): string => `${clean(file)}:${line}`;

/** One finding with its place, code and replacement. */
export function describeFinding(finding: Finding, width: number): string[] {
  const { snippet } = finding;
  const code = clean(snippet.lines[snippet.highlight - snippet.startLine] ?? '').slice(0, width - INDENT.length);
  return [
    headline(finding.severity, `${finding.title}${finding.subject ? ` (${clean(finding.subject)})` : ''}`, finding.ruleId, width),
    `${INDENT}${color.brand(place(finding))}`,
    ...(code ? [`${INDENT}${chalk.dim(code)}`] : []),
    ...(finding.replacement ? [paragraph(`Move to ${finding.replacement}.`, width)] : []),
  ];
}

const plural = (count: number, noun: string): string => `${count} ${noun}${count === 1 ? '' : 's'}`;

export function renderGuard({ files, blocking, warnings, skippedLarge }: GuardResult, columns = process.stderr.columns): string {
  const width = textWidth(columns);
  const out: string[] = [];
  if (blocking.length > 0) {
    out.push(`${color.critical.bold(`${symbols.fail} QrypSol stopped this commit.`)} ${plural(blocking.length, 'problem')} in the staged files:`, '');
    for (const finding of blocking.slice(0, MAX_SHOWN)) out.push(...describeFinding(finding, width), '');
    if (blocking.length > MAX_SHOWN) out.push(`  and ${blocking.length - MAX_SHOWN} more. Run ${command('scan .')} for the full list.`, '');
    const rule = blocking[0]?.ruleId ?? '';
    if (blocking.some(({ ruleId }) => ruleId.startsWith('secret/'))) out.push(wrapText('Move secrets to environment variables, then stage the file again. A real key that was ever pushed has to be replaced too.', width));
    out.push(
      `What does it mean? ${chalk.bold(command(`explain ${rule}`))}`,
      `False alarm? Add a comment with ${chalk.bold(`qrypsol-ignore ${rule}`)} on the line above.`,
      `To commit anyway: ${chalk.bold('git commit --no-verify')}`,
    );
  } else {
    out.push(`${color.good(symbols.ok)} QrypSol found nothing to stop in ${plural(files, 'staged file')}.`);
  }
  if (warnings.length > 0) {
    const places = warnings.slice(0, 3).map(place).join(', ');
    out.push(remark(`Possible ${warnings.length === 1 ? 'secret' : 'secrets'} at ${places}${warnings.length > 3 ? ` and ${warnings.length - 3} more places` : ''}. Not blocked, but check ${warnings.length === 1 ? 'it' : 'them'}.`, width));
  }
  if (skippedLarge.length > 0) out.push(remark(`Not checked, because larger than 2 MB: ${skippedLarge.slice(0, 3).map(clean).join(', ')}${skippedLarge.length > 3 ? ` and ${skippedLarge.length - 3} more` : ''}.`, width));
  return out.join('\n');
}
