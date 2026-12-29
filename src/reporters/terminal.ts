import chalk from 'chalk';
import { isPolicyRule } from '../engine/policy/policy.js';
import { stripControl } from '../engine/text.js';
import { type Finding, type LibraryStatus, type ScanResult, SEVERITIES, type Score } from '../engine/types.js';
import { color, command, gradeScale, gradeTicks, heading, nistTimeline, remark, scoreColor, SEVERITY_COLOR, severityTag, steps, symbols, textWidth, wrapText } from '../ui/terminal.js';
import { groupAssets } from './cbom.js';
import { renderPosture } from './compliance.js';
import { coverageNotes } from './notes.js';
import { type Problem, problemsIn } from './problems.js';

export { banner, SEVERITY_COLOR, wrapText } from '../ui/terminal.js';

const LABEL_WIDTH = 19;

function grades({ security, quantum }: ScanResult['scores'], width: number): string[] {
  const scale = Math.min(50, width - LABEL_WIDTH - 15);
  const line = (label: string, { score, grade }: Score): string => `  ${label.padEnd(LABEL_WIDTH)}${scoreColor(score).bold(grade.padEnd(2))} ${String(score).padStart(3)}  ${gradeScale(score, scale)}`;
  return [heading('Grades', 'A is best, F is worst'), line('Security hygiene', security), line('Quantum readiness', quantum), chalk.dim(`${' '.repeat(LABEL_WIDTH + 10)}${gradeTicks(scale)}`), ''];
}

function severities(findings: readonly Finding[], width: number): string[] {
  const counts = SEVERITIES.map((severity) => [severity, findings.filter((finding) => finding.severity === severity).length] as const);
  const most = Math.max(...counts.map(([, count]) => count));
  const room = Math.min(40, width - 20);
  return [
    heading('Findings', `${findings.length} in total`),
    ...counts.map(([severity, count]) => `  ${severityTag(severity)}  ${String(count).padStart(4)}  ${SEVERITY_COLOR[severity](symbols.bar.repeat(count === 0 ? 0 : Math.max(1, Math.round((count / most) * room))))}`),
    '',
  ];
}

export const truncate = (text: string, width: number): string => (text.length > width ? `…${text.slice(-(width - 1))}` : text);

/** As many places as fit in one line, then how many more there are. */
function placesLine(places: readonly string[], width: number): string {
  let line = truncate(places[0] ?? '', width - 10);
  let shown = 1;
  while (shown < places.length && line.length + (places[shown] as string).length + 12 <= width) line += `, ${places[shown++]}`;
  return shown < places.length ? `${line} and ${places.length - shown} more` : line;
}

function fixFirst(problems: readonly Problem[], limit: number, width: number): string[] {
  const indent = ' '.repeat(14);
  const out = [heading('Fix first', 'one line for each kind of problem')];
  for (const { severity, finding, places } of problems.slice(0, limit)) {
    const room = width - indent.length - finding.title.length - 2;
    const rule = finding.ruleId.length <= room ? `${finding.title}  ${chalk.dim(finding.ruleId)}` : `${wrapText(finding.title, width - indent.length, indent)}\n${indent}${chalk.dim(finding.ruleId)}`;
    out.push(`  ${severityTag(severity)}  ${rule}`, `${indent}${color.brand(placesLine(places, width - indent.length))}`);
  }
  const rest = problems.length - limit;
  if (rest > 0) out.push(chalk.dim(`${indent}${rest} more ${rest === 1 ? 'kind' : 'kinds'} of problem in the reports`));
  return [...out, ''];
}

/** Counts in one line, or below each other where the window is narrow. */
function counted(label: string, parts: readonly [number, string, (text: string) => string][], width: number): string {
  const indent = ' '.repeat(19);
  const isWide = indent.length + parts.map(([count, text]) => `${count} ${text}`).join(', ').length <= width;
  return `  ${label.padEnd(17)}${parts.map(([count, text, paint]) => (count > 0 ? paint(`${count} ${text}`) : chalk.dim(`${count} ${text}`))).join(isWide ? ', ' : `\n${indent}`)}`;
}

function cryptography(result: ScanResult, width: number): string[] {
  const groups = groupAssets(result.assets);
  const out: string[] = [];
  if (groups.length > 0) {
    const total = (status: string): number => groups.filter((group) => group.status === status).length;
    out.push(counted('Algorithms', [[total('vulnerable'), 'quantum-vulnerable', color.critical], [total('weak'), 'weak today', color.medium], [total('quantum-safe'), 'quantum-safe', color.good]], width));
  }
  if (result.libraries.length > 0) {
    const total = (...statuses: LibraryStatus[]): number => new Set(result.libraries.filter((library) => statuses.includes(library.status)).map((library) => library.purl)).size;
    out.push(counted('Crypto packages', [[total('unmaintained', 'broken', 'classical'), 'to replace', color.critical], [total('review'), 'to review', color.medium], [total('post-quantum'), 'post-quantum ready', color.good]], width));
  }
  if (out.length === 0) return [];
  if (groups.some((group) => group.status === 'vulnerable')) {
    const timeline = nistTimeline(new Date(result.scannedAt), Math.min(64, width - 2));
    out.push('', `  ${wrapText('NIST retires quantum-vulnerable cryptography on this schedule, at every key size:', width - 2, '  ')}`, ...timeline.split('\n').map((line) => `  ${line}`));
  }
  return [heading('Cryptography'), ...out, ''];
}

export interface WrittenReport {
  label: string;
  path: string;
}

export function reportList(reports: readonly WrittenReport[]): string {
  const width = Math.max(0, ...reports.map((report) => report.label.length));
  return [heading('Reports'), ...reports.map((report) => `  ${report.label.padEnd(width)}  ${color.brand(report.path)}`)].join('\n');
}

const OPEN: Partial<Record<NodeJS.Platform, string>> = { darwin: 'open', win32: 'start ""' };
const quoted = (file: string): string => (/[^\w./\\:-]/.test(file) ? `"${file}"` : file);

function nextSteps(problems: readonly Problem[], reports: readonly WrittenReport[], width: number): string[] {
  if (problems.length === 0) return [];
  // Rules from a file have no page of their own. Their text is in the reports.
  const first = problems.find(({ finding }) => !isPolicyRule(finding.ruleId));
  const pathOf = (name: string): string | undefined => reports.find(({ label }) => label === name)?.path;
  const [dashboard, plan] = [pathOf('Dashboard'), pathOf('Fix plan')];
  return [
    '',
    heading('What to do next'),
    steps([
      ...(first ? [['Learn what the first problem means', command(`explain ${first.finding.ruleId}`)] as const] : []),
      ...(dashboard ? [['See every finding with its code and fix', `${OPEN[process.platform] ?? 'xdg-open'} ${quoted(dashboard)}`] as const] : []),
      ...(plan ? [['Let your AI agent repair it. Give it', plan] as const] : []),
    ], width),
  ];
}

/** `limit` is the number of problems to list. */
export function renderTerminal(result: ScanResult, reports: readonly WrittenReport[], limit = 8, columns = process.stdout.columns): string {
  const { findings, scores, coverage } = result;
  const width = textWidth(columns);
  const files = coverage.filesScanned === 1 ? '1 file' : `${coverage.filesScanned} files`;
  const out = [`${chalk.bold('Scanned')} ${stripControl(result.target)} ${chalk.dim(`(${files}, ${(result.durationMs / 1000).toFixed(2)}s)`)}`, '', ...grades(scores, width)];

  const problems = problemsIn(findings);
  if (findings.length === 0) out.push(`${color.good(symbols.ok)} ${coverage.baseline?.known ? 'No new findings.' : 'No findings. Nothing here needs a fix.'}`, '');
  else out.push(...severities(findings, width), ...fixFirst(problems, limit, width));
  out.push(...cryptography(result, width));
  if (result.compliance) out.push(renderPosture(result.compliance), '');

  const notes = coverageNotes(result);
  if (notes.length > 0) out.push(heading('Good to know'), ...notes.map((note) => remark(note, width)), '');

  if (reports.length > 0) out.push(reportList(reports));
  out.push(...nextSteps(problems, reports, width));
  return out.join('\n').trimEnd();
}
