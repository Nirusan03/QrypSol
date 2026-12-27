import chalk from 'chalk';
import { probe, type ProbeCheck, type ProbeResult } from '../engine/probe.js';
import { stripControl } from '../engine/text.js';
import { banner, color, remark, severityTag, symbols, textWidth, wrapText } from '../ui/terminal.js';
import { startSpinner } from './spinner.js';

const MAX_VALUE = 160;

const tag = (result: ProbeCheck['result']): string =>
  result === 'ok' ? color.good(`${symbols.ok} Good    `) : result === 'unknown' ? color.low('? Unknown ') : severityTag(result);

/** One check per line: result, name, what the server sent, and what to change. */
export function renderProbe({ url, status, checks, redirect }: ProbeResult, columns?: number): string {
  const width = textWidth(columns);
  const names = Math.max(...checks.map(({ name }) => name.length));
  const indent = ' '.repeat(names + 14);
  const wrap = (text: string): string => wrapText(breakWords(text, width - indent.length), width - indent.length, indent);
  const out = [`${chalk.bold('Probed')} ${stripControl(url)} ${chalk.dim(`(HTTP ${status})`)}`, ''];
  for (const { name, result, value, advice } of checks) {
    const found = stripControl(value);
    out.push(`${tag(result)}  ${chalk.bold(name.padEnd(names))}  ${wrap(found.length > MAX_VALUE ? `${found.slice(0, MAX_VALUE)}…` : found)}`);
    if (advice) out.push(`${indent}${chalk.dim(wrap(advice))}`);
  }
  if (redirect) out.push('', remark(`This URL redirects to ${stripControl(redirect)}. Probe that address as well.`, width));
  const open = checks.filter(({ result }) => result !== 'ok' && result !== 'unknown').length;
  out.push('', open === 0 ? `${color.good(symbols.ok)} No problems found.` : chalk.bold(`${open} ${open === 1 ? 'item needs' : 'items need'} attention.`));
  return out.join('\n');
}

/** Splits words that are longer than a line, such as the sources in a security header. */
const breakWords = (text: string, width: number): string => text.replace(new RegExp(`\\S{${width}}(?=\\S)`, 'gu'), '$& ');

export async function runProbe(input: string, options: { timeout: number }): Promise<ProbeResult> {
  console.log(banner());
  const spinner = startSpinner(`Probing ${input}`, { announce: true });
  try {
    const result = await probe(input, options.timeout);
    spinner.stop();
    console.log(renderProbe(result, process.stdout.columns));
    return result;
  } finally {
    spinner.stop();
  }
}
