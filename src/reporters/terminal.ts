import chalk, { type ChalkInstance } from 'chalk';
import Table from 'cli-table3';
import { stripControl } from '../engine/text.js';
import { type Category, type Finding, type LibraryStatus, type ScanResult, SEVERITIES, type Score, type Severity } from '../engine/types.js';
import { VERSION } from '../version.js';
import { groupAssets } from './cbom.js';
import { renderPosture } from './compliance.js';
import { coverageNotes } from './notes.js';

const LETTERS: Record<string, string[]> = {
  Q: [' ██████╗ ', '██╔═══██╗', '██║   ██║', '██║▄▄ ██║', '╚██████╔╝', ' ╚══▀▀═╝ '],
  R: ['██████╗ ', '██╔══██╗', '██████╔╝', '██╔══██╗', '██║  ██║', '╚═╝  ╚═╝'],
  Y: ['██╗   ██╗', '╚██╗ ██╔╝', ' ╚████╔╝ ', '  ╚██╔╝  ', '   ██║   ', '   ╚═╝   '],
  P: ['██████╗ ', '██╔══██╗', '██████╔╝', '██╔═══╝ ', '██║     ', '╚═╝     '],
  S: ['███████╗', '██╔════╝', '███████╗', '╚════██║', '███████║', '╚══════╝'],
  O: [' ██████╗ ', '██╔═══██╗', '██║   ██║', '██║   ██║', '╚██████╔╝', ' ╚═════╝ '],
  L: ['██╗     ', '██║     ', '██║     ', '██║     ', '███████╗', '╚══════╝'],
};

export function banner(): string {
  const rows = Array.from({ length: 6 }, (_, row) => [...'QRYPSOL'].map((letter) => LETTERS[letter]?.[row] ?? '').join(''));
  const shades = ['#a5b4fc', '#99aefa', '#8ba8f8', '#7ca3f5', '#6b9ef2', '#5999ef'];
  const art = rows.map((row, index) => chalk.hex(shades[index] as string)(row)).join('\n');
  return `\n${art}\n${chalk.dim(`v${VERSION}  Security hygiene and post-quantum readiness, checked on your machine`)}\n`;
}

export const SEVERITY_COLOR: Record<Severity, ChalkInstance> = {
  CRITICAL: chalk.bgRed.white.bold,
  HIGH: chalk.red,
  MEDIUM: chalk.yellow,
  LOW: chalk.blue,
};

/** Wraps plain text at spaces. Every line after the first starts with `indent`. */
export function wrapText(text: string, width: number, indent = ''): string {
  const lines: string[] = [];
  let line = '';
  for (const word of text.split(' ')) {
    if (line && line.length + word.length + 1 > width) {
      lines.push(line);
      line = word;
    } else {
      line = line ? `${line} ${word}` : word;
    }
  }
  return [...lines, line].join(`\n${indent}`);
}

const BAR_WIDTH = 24;

function scoreLine(label: string, { score, grade }: Score): string {
  const color = score >= 80 ? chalk.green : score >= 60 ? chalk.yellow : chalk.red;
  const filled = Math.round((score / 100) * BAR_WIDTH);
  const bar = color('█'.repeat(filled)) + chalk.dim('░'.repeat(BAR_WIDTH - filled));
  return `  ${label.padEnd(19)} ${bar}  ${color.bold(grade.padEnd(2))}  ${chalk.dim(`${score}/100`)}`;
}

const count = (findings: readonly Finding[], severity: Severity, category?: Category): number =>
  findings.filter((finding) => finding.severity === severity && (!category || finding.category === category)).length;

function severityTable(findings: readonly Finding[]): string {
  const table = new Table({
    head: ['Severity', 'Security hygiene', 'Quantum readiness', 'Total'].map((text) => chalk.bold(text)),
    colAligns: ['left', 'right', 'right', 'right'],
    style: { head: [], border: ['gray'] },
  });
  const cell = (value: number): string => (value === 0 ? chalk.dim('0') : String(value));
  for (const severity of SEVERITIES) {
    table.push([
      SEVERITY_COLOR[severity](severity),
      cell(count(findings, severity, 'security')),
      cell(count(findings, severity, 'quantum')),
      cell(count(findings, severity)),
    ]);
  }
  return table.toString();
}

export const truncate = (text: string, width: number): string => (text.length > width ? `…${text.slice(-(width - 1))}` : text);

function findingsTable(findings: readonly Finding[], limit: number): string {
  const table = new Table({
    head: ['Severity', 'Finding', 'Location'].map((text) => chalk.bold(text)),
    style: { head: [], border: ['gray'] },
    wordWrap: true,
    colWidths: [10, 50, 38],
  });
  for (const finding of findings.slice(0, limit)) {
    const detail = finding.subject ? chalk.dim(` (${finding.subject})`) : '';
    table.push([SEVERITY_COLOR[finding.severity](finding.severity), `${finding.title}${detail}`, truncate(`${finding.file}:${finding.line}`, 36)]);
  }
  return table.toString();
}

export interface WrittenReport {
  label: string;
  path: string;
}

export function renderTerminal(result: ScanResult, reports: readonly WrittenReport[], limit = 12): string {
  const { findings, scores, coverage } = result;
  const out: string[] = [];
  const files = coverage.filesScanned === 1 ? '1 file' : `${coverage.filesScanned} files`;
  out.push(`${chalk.bold('Scanned')} ${stripControl(result.target)} ${chalk.dim(`(${files}, ${(result.durationMs / 1000).toFixed(2)}s)`)}`, '');
  out.push(scoreLine('Security hygiene', scores.security), scoreLine('Quantum readiness', scores.quantum), '');
  out.push(severityTable(findings), '');

  if (findings.length === 0) {
    out.push(chalk.green(coverage.baseline?.known ? 'No new findings.' : 'No findings.'), '');
  } else {
    out.push(findingsTable(findings, limit));
    if (findings.length > limit) out.push(chalk.dim(`  ${findings.length - limit} more in the reports below.`));
    out.push('');
  }

  const groups = groupAssets(result.assets);
  if (groups.length > 0) {
    const total = (status: string): number => groups.filter((group) => group.status === status).length;
    out.push(
      `${chalk.bold('Algorithms found')}  ${chalk.red(`${total('vulnerable')} quantum-vulnerable`)}, ${chalk.yellow(`${total('weak')} weak`)}, ${chalk.green(`${total('quantum-safe')} quantum-safe`)}`,
      '',
    );
  }

  if (result.libraries.length > 0) {
    const total = (...statuses: LibraryStatus[]): number => new Set(result.libraries.filter((library) => statuses.includes(library.status)).map((library) => library.purl)).size;
    out.push(
      `${chalk.bold('Crypto packages')}   ${chalk.red(`${total('unmaintained', 'broken', 'classical')} to replace`)}, ${chalk.yellow(`${total('review')} to review`)}, ${chalk.green(`${total('post-quantum')} post-quantum ready`)}`,
      '',
    );
  }

  if (result.compliance) out.push(renderPosture(result.compliance), '');

  const notes = coverageNotes(result);
  if (notes.length > 0) out.push(...notes.map((note) => chalk.yellow(`! ${note}`)), '');

  out.push(reportList(reports));
  return out.join('\n');
}

export function reportList(reports: readonly WrittenReport[]): string {
  const width = Math.max(0, ...reports.map((report) => report.label.length));
  return [chalk.bold('Reports'), ...reports.map((report) => `  ${report.label.padEnd(width)}  ${chalk.cyan(report.path)}`)].join('\n');
}
