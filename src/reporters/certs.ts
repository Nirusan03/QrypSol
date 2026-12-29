import chalk from 'chalk';
import { type CertRun, day, daysLeft, labelOf } from '../certs/audit.js';
import type { CertItem } from '../certs/read.js';
import { ALGORITHMS } from '../engine/algorithms.js';
import { stripControl } from '../engine/text.js';
import { color, command, heading, nistTimeline, remark, severitySummary, symbols, textWidth, wrapText } from '../ui/terminal.js';
import { byRule, plural, problemBlock, settingsNotes } from './agents.js';

const MAX_LISTED = 25;

const STATUS = {
  vulnerable: () => color.medium('quantum-vulnerable'),
  weak: () => color.critical('weak today'),
  'quantum-safe': () => color.good('quantum-safe'),
} as const;

function inventoryLine(item: CertItem, now: Date): string {
  const { key, certificate, encrypted, kind } = item;
  const details = [
    key ? STATUS[ALGORITHMS[key.algorithm].status]() : chalk.dim('kind of key not readable'),
    ...(certificate ? [certificate.notAfter <= now ? color.critical(`ended ${day(certificate.notAfter)}`) : `until ${day(certificate.notAfter)}${daysLeft(certificate.notAfter, now) <= 30 ? color.medium(' (soon)') : ''}`, chalk.dim(certificate.signature.name)] : []),
    ...(kind === 'private-key' ? [encrypted ? 'with a password' : color.medium('without a password')] : []),
  ];
  return `  ${chalk.bold(stripControl(labelOf(item)))}  ${details.join(chalk.dim(', '))}\n      ${color.brand(`${item.file}:${item.line}`)}`;
}

export function certNotes(run: CertRun): string[] {
  const [first] = run.unreadable;
  const open = run.items.filter(({ kind, encrypted }) => kind === 'private-key' && !encrypted).length;
  return [
    ...(open > 0 ? [`${plural(open, 'private key has', 'private keys have')} no password, so whoever can read the file can use the key. Keep such files out of Git, and readable for one user only.`] : []),
    ...(first ? [`${stripControl(first)}${run.unreadable.length > 1 ? ` and ${plural(run.unreadable.length - 1, 'other file')}` : ''} ${run.unreadable.length > 1 ? 'have' : 'has'} the ending of a key or certificate, but something in there could not be read as one.`] : []),
    ...settingsNotes(run),
  ];
}

export function renderCerts(run: CertRun, written: string | undefined, columns?: number): string {
  const width = textWidth(columns);
  const target = stripControl(run.target);
  const now = new Date(run.scannedAt);
  const notes = certNotes(run).map((note) => remark(note, width));
  if (run.items.length === 0) {
    return [`${chalk.bold('Nothing to check in')} ${target}.`, wrapText('No certificates or keys were found. QrypSol reads files that end in .pem, .crt, .cer, .der, .pub or .key.', width), ...(notes.length > 0 ? ['', ...notes] : [])].join('\n');
  }
  const count = (kind: CertItem['kind']): number => run.items.filter((item) => item.kind === kind).length;
  const parts = [count('certificate') && plural(count('certificate'), 'certificate'), count('public-key') && plural(count('public-key'), 'public key'), count('private-key') && plural(count('private-key'), 'private key')].filter(Boolean);
  const out = [`${chalk.bold('Checked')} ${target} ${chalk.dim(`(${parts.join(', ')} in ${plural(run.files, 'file')}, ${(run.durationMs / 1000).toFixed(2)}s, no network)`)}`, ''];
  for (const findings of byRule(run.findings).values()) out.push(...problemBlock(findings, width, { code: false }));

  out.push(heading('Everything that was found'), ...run.items.slice(0, MAX_LISTED).map((item) => inventoryLine(item, now)));
  if (run.items.length > MAX_LISTED) out.push(chalk.dim(`  and ${run.items.length - MAX_LISTED} more. Add --cbom to write all of them to a file.`));
  if (run.items.some(({ key }) => key && ALGORITHMS[key.algorithm].status === 'vulnerable')) {
    out.push('', `  ${wrapText('NIST retires quantum-vulnerable keys on this schedule, at every key size:', width - 2, '  ')}`, ...nistTimeline(now, Math.min(64, width - 2)).split('\n').map((line) => `  ${line}`));
  }
  out.push('');
  const summary = severitySummary(run.findings);
  out.push(summary ? `${chalk.bold(plural(run.findings.length, 'finding'))}: ${summary}.` : `${color.good(symbols.ok)} No findings.`);
  const [first] = run.findings;
  if (first) out.push(`To learn what a finding means: ${chalk.bold(command(`explain ${first.ruleId}`))}`);
  if (written) out.push('', `${chalk.bold('CBOM')}  ${color.brand(written)}`);
  return [...out, ...(notes.length > 0 ? ['', ...notes] : [])].join('\n');
}
