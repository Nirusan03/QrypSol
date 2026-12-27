import chalk from 'chalk';
import Table from 'cli-table3';
import { probe, type ProbeCheck, type ProbeResult } from '../engine/probe.js';
import { stripControl } from '../engine/text.js';
import { SEVERITY_COLOR } from '../reporters/terminal.js';
import { startSpinner } from './spinner.js';

const RESULT_LABEL = (result: ProbeCheck['result']): string =>
  result === 'ok' ? chalk.green('OK') : result === 'unknown' ? chalk.cyan('UNKNOWN') : SEVERITY_COLOR[result](result);

export function renderProbe(result: ProbeResult): string {
  const table = new Table({
    head: ['Check', 'Result', 'Found'].map((text) => chalk.bold(text)),
    colWidths: [28, 11, 58],
    style: { head: [], border: ['gray'] },
  });
  for (const check of result.checks) {
    const found = stripControl(check.value);
    const shown = found.length > 160 ? `${found.slice(0, 160)}…` : found;
    table.push([check.name, RESULT_LABEL(check.result), check.advice ? `${wrap(shown, 56)}\n${chalk.dim(wrap(check.advice, 56))}` : wrap(shown, 56)]);
  }
  const out = [`${chalk.bold('Probed')} ${stripControl(result.url)} ${chalk.dim(`(HTTP ${result.status})`)}`, '', table.toString()];
  if (result.redirect) out.push('', chalk.yellow(`! This URL redirects to ${stripControl(result.redirect)}. Probe that address as well.`));
  const open = result.checks.filter((check) => check.result !== 'ok' && check.result !== 'unknown').length;
  out.push('', open === 0 ? chalk.green('No problems found.') : `${open} ${open === 1 ? 'item needs' : 'items need'} attention.`);
  return out.join('\n');
}

/** Wraps before colours are added, because the table would count colour codes as text. */
function wrap(text: string, width: number): string {
  const lines = [''];
  const parts = new RegExp(`.{1,${width}}`, 'gu');
  for (const word of text.split(' ').flatMap((item) => item.match(parts) ?? [''])) {
    const last = lines.at(-1) as string;
    if (last && last.length + word.length + 1 > width) lines.push(word);
    else lines[lines.length - 1] = last ? `${last} ${word}` : word;
  }
  return lines.join('\n');
}

export async function runProbe(input: string, options: { timeout: number }): Promise<ProbeResult> {
  const spinner = startSpinner(`Probing ${input}`, { announce: true });
  try {
    const result = await probe(input, options.timeout);
    spinner.stop();
    console.log(renderProbe(result));
    return result;
  } finally {
    spinner.stop();
  }
}
