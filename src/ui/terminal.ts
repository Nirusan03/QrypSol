// The parts that all commands print with: colours, symbols, scales and lists.
import chalk, { type ChalkInstance } from 'chalk';
import { type Finding, SEVERITIES, type Severity } from '../engine/types.js';
import { VERSION } from '../version.js';
import { TERMINAL } from './theme.js';

/** With 16 colours, the terminal's own palette fits better than the nearest match. */
const tone = (hex: string, basic: 'blue' | 'red' | 'yellow' | 'green' | 'gray'): ChalkInstance => (chalk.level >= 2 ? chalk.hex(hex) : chalk[basic]);

export const color = {
  brand: tone(TERMINAL.brand, 'blue'),
  critical: tone(TERMINAL.critical, 'red'),
  high: tone(TERMINAL.high, 'red'),
  medium: tone(TERMINAL.medium, 'yellow'),
  low: tone(TERMINAL.low, 'gray'),
  good: tone(TERMINAL.good, 'green'),
} as const;

const UNICODE = { ok: '✓', fail: '✗', warn: '!', marker: '●', CRITICAL: '■', HIGH: '▲', MEDIUM: '◆', LOW: '○', arrow: '▶', done: '━', rest: '─', tick: '┼', bar: '█' };
const BASIC: typeof UNICODE = { ok: '√', fail: 'x', warn: '!', marker: 'o', CRITICAL: '■', HIGH: '^', MEDIUM: '*', LOW: '-', arrow: '>', done: '=', rest: '─', tick: '┼', bar: '█' };

/** The old Windows console and the Linux text console do not have every character. */
export const symbolsFor = (platform: NodeJS.Platform, env: NodeJS.ProcessEnv): typeof UNICODE => {
  if (platform !== 'win32') return env['TERM'] === 'linux' ? BASIC : UNICODE;
  return env['WT_SESSION'] || env['TERM_PROGRAM'] || env['TERM'] || env['ConEmuTask'] ? UNICODE : BASIC;
};
export const symbols = symbolsFor(process.platform, process.env);

export const SEVERITY_COLOR: Record<Severity, ChalkInstance> = { CRITICAL: color.critical.bold, HIGH: color.high, MEDIUM: color.medium, LOW: color.low };

const word = (severity: Severity): string => `${severity.charAt(0)}${severity.slice(1).toLowerCase()}`;

/** Shape and name, 10 characters wide. The shape is the same in the report and in the app. */
export const severityTag = (severity: Severity): string => `${SEVERITY_COLOR[severity](`${symbols[severity]} ${word(severity)}`)}${' '.repeat(8 - severity.length)}`;

/** First line of every command. */
export function banner(): string {
  const name = chalk.level >= 2 ? chalk.bgHex(TERMINAL.brand).white.bold(' QrypSol ') : chalk.bgBlue.white.bold(' QrypSol ');
  return `\n${name} ${VERSION}  ${chalk.dim('Runs on this machine. Your code is never uploaded.')}\n`;
}

export const heading = (text: string, detail = ''): string => `${color.brand.bold(text)}${detail ? `  ${chalk.dim(detail)}` : ''}`;

/** Width for text, whatever the window is. */
export const textWidth = (columns: number | undefined): number => Math.max(50, Math.min(columns ?? 100, 100));

/** Wraps plain text at spaces. Every line after the first starts with `indent`. */
export function wrapText(text: string, width: number, indent = ''): string {
  const lines: string[] = [];
  let line = '';
  for (const part of text.split(' ')) {
    if (line && line.length + part.length + 1 > width) {
      lines.push(line);
      line = part;
    } else {
      line = line ? `${line} ${part}` : part;
    }
  }
  return [...lines, line].join(`\n${indent}`);
}

/** Leaves out the start of a long path, because the end says more. */
export const truncateStart = (text: string, width: number): string => (text.length > width ? `…${text.slice(-(width - 1))}` : text);

/** Everything about a finding stands under its title. */
export const INDENT = ' '.repeat(12);

/** Severity, title and a quiet detail such as the rule. The detail moves to its own line when it does not fit. */
export function headline(severity: Severity, title: string, detail: string, width: number): string {
  const room = width - INDENT.length;
  const text = title.length + detail.length + 2 <= room ? `${chalk.bold(title)}  ${chalk.dim(detail)}` : `${chalk.bold(wrapText(title, room, INDENT))}\n${INDENT}${chalk.dim(detail)}`;
  return `${severityTag(severity)}  ${text}`;
}

/** Text of a finding, wrapped and indented. */
export const paragraph = (text: string, width: number): string => `${INDENT}${wrapText(text, width - INDENT.length, INDENT)}`;

/** `1  text`, with the following lines under the text. */
export const bullet = (mark: string, text: string, width: number): string => `  ${color.brand.bold(mark)}  ${wrapText(text, width - 5, '     ')}`;

/** A remark that is not a finding. */
export const remark = (text: string, width = 100): string => `${color.medium(symbols.warn)} ${wrapText(text, width - 2, '  ')}`;

/** `2 critical, 5 high`, without the ones that are zero. */
export const severitySummary = (findings: readonly Pick<Finding, 'severity'>[]): string =>
  SEVERITIES.flatMap((severity) => {
    const count = findings.filter((finding) => finding.severity === severity).length;
    return count > 0 ? [`${count} ${severity.toLowerCase()}`] : [];
  }).join(', ');

export const scoreColor = (score: number): ChalkInstance => (score >= 80 ? color.good : score >= 60 ? color.medium : color.critical);

const cell = (score: number, width: number): number => Math.min(width - 1, Math.round((score / 100) * width));

/** A line from 0 to 100 with a marker at the score. */
export function gradeScale(score: number, width: number): string {
  const at = cell(score, width);
  const paint = scoreColor(score);
  return `${paint(symbols.done.repeat(at) + symbols.marker)}${chalk.dim(symbols.rest.repeat(width - at - 1))}`;
}

/** The letters under the scale, each where its range starts. */
export function gradeTicks(width: number): string {
  const letters = Array.from({ length: width }, () => ' ');
  for (const [letter, start] of [['F', 0], ['D', 60], ['C', 70], ['B', 80], ['A', 90]] as const) letters[cell(start, width)] = letter;
  return letters.join('').trimEnd();
}

const FIRST_YEAR = 2026;
const LAST_YEAR = 2039;

/** Where today stands on the schedule of NIST IR 8547. Three lines. */
export function nistTimeline(now: Date, width: number): string {
  const column = (year: number): number => Math.max(0, Math.min(width - 2, Math.round(((year - FIRST_YEAR) / (LAST_YEAR - FIRST_YEAR)) * width)));
  const today = column(now.getUTCFullYear() + now.getUTCMonth() / 12);
  const limits = [column(2031), column(2036)];
  const line = Array.from({ length: width }, (_, index) => {
    if (index === today) return color.brand.bold(symbols.marker);
    if (index === width - 1) return chalk.dim(symbols.arrow);
    if (index === limits[0]) return color.medium.bold(symbols.tick);
    if (index === limits[1]) return color.critical.bold(symbols.tick);
    return index < today ? color.brand(symbols.done) : chalk.dim(symbols.rest);
  }).join('');
  const label = (texts: readonly [number, string][]): string => {
    let out = '';
    for (const [at, text] of texts) if (at >= out.length + (out ? 1 : 0)) out = `${out.padEnd(at)}${text}`;
    return out;
  };
  const [deprecated = 0, disallowed = 0] = limits;
  // A date label that would run into the next one is left out. The marker still shows the place.
  const dates = label([...(today + 6 <= deprecated || (today > deprecated + 11 && today + 6 <= disallowed) ? [[today, 'today'] as [number, string]] : []), [deprecated, 'end of 2030'], [disallowed, 'end of 2035']].sort((a, b) => (a[0] as number) - (b[0] as number)) as [number, string][]);
  const states = `${' '.repeat(deprecated)}${color.medium('deprecated')}${' '.repeat(Math.max(1, disallowed - deprecated - 'deprecated'.length))}${color.critical('disallowed')}`;
  return [line, dates, states].join('\n');
}

/** Numbered steps: what to do, and the command that does it. The commands move below the text where the window is narrow. */
export function steps(items: readonly (readonly [text: string, command: string])[], columns = 100): string {
  const width = Math.max(...items.map(([text]) => text.length));
  const isWide = items.every(([, command]) => width + command.length + 7 <= columns);
  return items.map(([text, command], index) => `  ${color.brand.bold(String(index + 1))}  ${isWide ? `${text.padEnd(width)}  ` : `${text}\n     `}${chalk.bold(command)}`).join('\n');
}

/** `npx qrypsol` for people who started it that way, because they have no `qrypsol` command. */
export const command = (args: string): string => `${process.env['npm_command'] === 'exec' ? 'npx ' : ''}qrypsol${args ? ` ${args}` : ''}`;
