import { businessImpact } from '../compliance/impact.js';
import { controlLabels } from '../compliance/labels.js';
import { transitionFor } from '../compliance/nist.js';
import { type ControlStatus, evidenceOf, type FrameworkResult, type Posture, POSTURE_NOTE } from '../compliance/posture.js';
import { buildRoadmap, type RoadmapPhase } from '../compliance/roadmap.js';
import { type RiskLevel, verdictFor } from '../compliance/verdict.js';
import { severityRank } from '../engine/scorer.js';
import { type Finding, type ScanResult, SEVERITIES, type Score, type Severity } from '../engine/types.js';
import { fitWidth, keep, PAGE, PdfDocument, type TextStyle, textWidth, wrapWidth } from '../pdf/document.js';
import { LIGHT } from '../ui/theme.js';
import { VERSION } from '../version.js';
import { severityText, STATUS_WORD } from './compliance.js';
import { coverageNotes } from './notes.js';

const TITLE = 'Executive Security & PQC Audit Report';
// Paper is always light.
const { ink: INK, ink2: MUTED, ink3: FAINT, line: RULE, page: SURFACE, rail: BAND, good: GOOD, medium: WARNING, high: SERIOUS, critical: CRITICAL, low: NEUTRAL } = LIGHT;

const LEFT = 48;
const WIDTH = PAGE.width - LEFT * 2;
const RIGHT = LEFT + WIDTH;
const TOP = 52;
/** Below this line there is only the footer. */
const BOTTOM = PAGE.height - 58;

/** Rules shown with code. The rest is in the dashboard, and a report that nobody finishes helps nobody. */
const MAX_FINDINGS = 16;
/** Leaves room for high findings when there are many critical ones. */
const MAX_CRITICAL = 10;
const MAX_OTHERS = 60;

type Mark = Severity | ControlStatus;
const RISK_MARK: Record<RiskLevel, Mark> = {
  'Critical risk': 'CRITICAL',
  'High risk': 'HIGH',
  'Moderate risk': 'MEDIUM',
  'Migration needed': 'MEDIUM',
  'Low risk': 'LOW',
  'No problems found': 'pass',
  'Nothing was checked': 'not-assessed',
};
const STATUS_ORDER = ['pass', 'warn', 'fail', 'not-assessed'] as const;
const STATUS_FILL: Record<ControlStatus, string> = { pass: GOOD, warn: WARNING, fail: CRITICAL, 'not-assessed': LIGHT.edge };

const plural = (count: number, one: string, many = `${one}s`): string => `${count} ${count === 1 ? one : many}`;
const capitalize = (text: string): string => `${text.charAt(0).toUpperCase()}${text.slice(1).toLowerCase()}`;

/** Places blocks below each other and starts a new page when one does not fit. */
class Report {
  readonly doc: PdfDocument;
  y = TOP;

  constructor(private readonly result: ScanResult) {
    this.doc = new PdfDocument({ title: `${TITLE}: ${result.target}`, created: new Date(result.scannedAt) });
    this.doc.addPage();
  }

  newPage(): void {
    this.doc.addPage();
    this.y = TOP;
  }

  ensure(height: number): void {
    if (this.y + height > BOTTOM) this.newPage();
  }

  /** Writes wrapped text at the cursor and moves the cursor below it. A label, such as a number, stands in front of it. */
  paragraph(text: string, { x = LEFT, width = WIDTH, size = 10, lead = 1.45, label, ...style }: TextStyle & { x?: number; width?: number; lead?: number; label?: string } = {}): void {
    const indent = label === undefined ? 0 : 18;
    wrapWidth(text, style.font ?? 'regular', size, width - indent).forEach((line, index) => {
      this.ensure(size * lead);
      this.y += size * lead;
      const y = this.y - size * (lead - 1) * 0.6;
      if (label !== undefined && index === 0) this.doc.text(x, y, label, { color: INK, ...style, font: 'bold', size });
      this.doc.text(x + indent, y, line, { color: INK, ...style, size });
    });
  }

  section(title: string, intro: string): void {
    this.newPage();
    this.doc.bookmark(title, this.y - 12);
    this.y += 20;
    this.doc.text(LEFT, this.y, title, { font: 'bold', size: 20, color: INK });
    this.y += 8;
    this.paragraph(intro, { color: MUTED });
    this.y += 12;
  }

  /** The same shapes as in the dashboard, so that the meaning never depends on colour alone. */
  mark(kind: Mark, x: number, y: number, size = 9): void {
    const at = (points: readonly [number, number][]): [number, number][] => points.map(([px, py]) => [x + (px * size) / 14, y + (py * size) / 14]);
    if (kind === 'CRITICAL' || kind === 'fail') this.doc.polygon(at([[4, 0], [10, 0], [14, 4], [14, 10], [10, 14], [4, 14], [0, 10], [0, 4]]), { fill: CRITICAL });
    else if (kind === 'HIGH') this.doc.polygon(at([[7, 0.5], [14, 13], [0, 13]]), { fill: SERIOUS });
    else if (kind === 'MEDIUM' || kind === 'warn') this.doc.polygon(at([[7, 0], [14, 7], [7, 14], [0, 7]]), { fill: WARNING });
    else if (kind === 'LOW') this.doc.circle(x + size / 2, y + size / 2, size * 0.36, { stroke: NEUTRAL, lineWidth: size * 0.17 });
    else if (kind === 'pass') this.doc.polygon(at([[1, 7.5], [5, 11.5], [13, 3]]), { stroke: GOOD, lineWidth: size * 0.2 }, false);
    else this.doc.polygon(at([[2, 7], [12, 7]]), { stroke: NEUTRAL, lineWidth: size * 0.17 }, false);
  }

  /** Header row of a table. */
  columns(cells: readonly (readonly [x: number, label: string])[]): void {
    this.y += 11;
    for (const [x, label] of cells) this.doc.text(x, this.y, label, { size: 8, color: MUTED });
    this.y += 5;
    this.doc.line(LEFT, this.y, RIGHT, this.y, RULE);
  }

  footers(): void {
    const total = this.doc.pageCount;
    for (let index = 0; index < total; index++) {
      this.doc.onPage(index, () => {
        const y = PAGE.height - 30;
        const page = `Page ${index + 1} of ${total}`;
        this.doc.line(LEFT, y - 14, RIGHT, y - 14, RULE);
        const made = `Made by QrypSol ${VERSION} on this machine. Detected secrets are redacted.`;
        this.doc.text(LEFT, y, fitWidth(`${this.result.target}  |  ${made}`, 'regular', 8, WIDTH - 80), { size: 8, color: MUTED });
        this.doc.text(RIGHT - textWidth(page, 'regular', 8), y, page, { size: 8, color: MUTED });
      });
    }
  }
}

function gradeCard(report: Report, x: number, width: number, label: string, about: string, { score, grade }: Score): void {
  const { doc, y } = report;
  const fill = score >= 80 ? GOOD : score >= 60 ? WARNING : CRITICAL;
  doc.rect(x, y, width, 112, { fill: SURFACE }, 6);
  doc.text(x + 16, y + 24, label, { font: 'bold', size: 11, color: INK });
  doc.text(x + 16, y + 72, grade, { font: 'bold', size: 42, color: INK });
  const beside = x + 28 + textWidth(grade, 'bold', 42);
  doc.text(beside, y + 72, `${score} of 100`, { size: 12, color: MUTED });
  doc.rect(x + 16, y + 84, width - 32, 5, { fill: RULE }, 2.5);
  doc.rect(x + 16, y + 84, ((width - 32) * score) / 100, 5, { fill }, 2.5);
  doc.text(x + 16, y + 103, about, { size: 8, color: MUTED });
}

function cover(report: Report, result: ScanResult): void {
  const { doc } = report;
  const evidence = evidenceOf(result);
  doc.bookmark('Executive summary', 0);
  const project = wrapWidth(result.target, 'bold', 17, WIDTH);
  const shown = project.length > 2 ? [project[0] as string, fitWidth(project.slice(1).join(''), 'bold', 17, WIDTH)] : project;
  const band = 138 + shown.length * 21;
  doc.rect(0, 0, PAGE.width, band, { fill: BAND });
  doc.text(LEFT, 54, 'QrypSol', { font: 'bold', size: 12, color: LIGHT.railInk2 });
  doc.text(LEFT, 88, TITLE, { font: 'bold', size: 24, color: LIGHT.railInk });
  shown.forEach((line, index) => doc.text(LEFT, 119 + index * 21, line, { font: 'bold', size: 17, color: LIGHT.railInk2 }));
  const { filesScanned } = result.coverage;
  doc.text(LEFT, band - 20, `Scanned on ${result.scannedAt.slice(0, 10)} at ${result.scannedAt.slice(11, 16)} UTC. ${plural(filesScanned, 'file')}.`, { size: 10, color: LIGHT.railInk2 });

  report.y = band + 26;
  const half = (WIDTH - 14) / 2;
  gradeCard(report, LEFT, half, 'Security hygiene', 'Secrets, unsafe code and packages', result.scores.security);
  gradeCard(report, LEFT + half + 14, half, 'Quantum readiness', 'Encryption, signatures and TLS', result.scores.quantum);
  report.y += 112 + 30;

  const verdict = verdictFor(result);
  report.mark(RISK_MARK[verdict.level], LEFT, report.y - 1, 15);
  doc.text(LEFT + 23, report.y + 12, verdict.level, { font: 'bold', size: 17, color: INK });
  report.y += 20;
  for (const text of verdict.text) {
    report.y += 5;
    report.paragraph(text, { size: 10.5 });
  }

  report.y += 20;
  const quarter = (WIDTH - 3 * 10) / 4;
  SEVERITIES.forEach((severity, index) => {
    const x = LEFT + index * (quarter + 10);
    doc.rect(x, report.y, quarter, 52, { fill: SURFACE }, 6);
    report.mark(severity, x + 12, report.y + 11, 9);
    doc.text(x + 26, report.y + 19, capitalize(severity), { size: 9, color: MUTED });
    doc.text(x + 12, report.y + 42, String(evidence.filter((finding) => finding.severity === severity).length), { font: 'bold', size: 18, color: INK });
  });
  report.y += 52;
  const extra = evidence.length - result.findings.length;
  if (extra > 0) {
    report.y += 4;
    report.paragraph(`These numbers include ${plural(extra, 'finding')} in infrastructure files, which do not change the two grades.`, { size: 8, color: MUTED });
  }

  if (verdict.steps.length > 0) {
    report.y += 20;
    doc.text(LEFT, report.y + 6, 'What to do first', { font: 'bold', size: 12, color: INK });
    report.y += 10;
    verdict.steps.forEach((step, index) => {
      report.y += 4;
      report.paragraph(step, { label: `${index + 1}.`, size: 10.5 });
    });
  }
}

function matrix(report: Report, { frameworks }: Posture): void {
  const { doc } = report;
  report.section('Compliance matrix', `${POSTURE_NOTE} Fail needs work before an audit. Warn is allowed for now or minor.`);
  const bar = { x: LEFT + 190, width: 130 };
  const at = (index: number): number => LEFT + 340 + index * 38;
  report.columns([[LEFT, 'Framework'], [bar.x, 'Share of controls'], ...STATUS_ORDER.map((status, index) => [at(index), STATUS_WORD[status]] as const)]);
  for (const { label, summary, controls } of frameworks) {
    report.y += 18;
    doc.text(LEFT, report.y, label, { font: 'bold', size: 10, color: INK });
    let x = bar.x;
    for (const status of STATUS_ORDER) {
      const width = (bar.width * summary[status]) / controls.length;
      doc.rect(x, report.y - 8, width - 1.5, 9, { fill: STATUS_FILL[status] });
      x += width;
    }
    STATUS_ORDER.forEach((status, index) => doc.text(at(index), report.y, String(summary[status]), { size: 10, color: summary[status] > 0 ? INK : FAINT }));
    report.y += 7;
    doc.line(LEFT, report.y, RIGHT, report.y, RULE);
  }
  report.y += 3;
  for (const framework of frameworks) controlTable(report, framework);
}

function controlTable(report: Report, { id: framework, label, controls }: FrameworkResult): void {
  const { doc } = report;
  const first = framework === 'nist' ? 96 : 52;
  const text = { x: LEFT + first, width: 316 - first };
  const result = LEFT + 336;
  const findings = { x: LEFT + 408, width: RIGHT - LEFT - 408 };
  const rows = controls.map((control) => ({
    ...control,
    titleLines: wrapWidth(control.title, 'regular', 9.5, text.width),
    scopeLines: wrapWidth(control.scope, 'regular', 8, text.width),
    countLines: control.total === 0 ? ['None'] : wrapWidth(severityText(control.counts).split(', ').map(keep).join(', '), 'regular', 8.5, findings.width),
  }));
  const heightOf = ({ titleLines, scopeLines, countLines }: (typeof rows)[number]): number => 10 + Math.max(titleLines.length * 12 + scopeLines.length * 10, countLines.length * 11 + 2);
  // The heading never stands alone at the end of a page.
  report.ensure(44 + rows.slice(0, 2).reduce((sum, row) => sum + heightOf(row), 0));
  report.y += 20;
  doc.text(LEFT, report.y, label, { font: 'bold', size: 12, color: INK });
  report.y += 2;
  const header = (): void => report.columns([[LEFT, 'Control'], [text.x, 'Requirement and what was checked'], [result, 'Result'], [findings.x, 'Findings']]);
  header();
  for (const row of rows) {
    const height = heightOf(row);
    if (report.y + height > BOTTOM) {
      report.newPage();
      header();
    }
    const y = report.y + 14;
    doc.text(LEFT, y, row.id, { font: 'bold', size: 9.5, color: INK });
    row.titleLines.forEach((line, index) => doc.text(text.x, y + index * 12, line, { size: 9.5, color: INK }));
    row.scopeLines.forEach((line, index) => doc.text(text.x, y + row.titleLines.length * 12 - 1 + index * 10, line, { size: 8, color: MUTED }));
    report.mark(row.status, result, y - 7.5, 8.5);
    doc.text(result + 13, y, STATUS_WORD[row.status], { size: 9.5, color: INK });
    row.countLines.forEach((line, index) => doc.text(findings.x, y + index * 11, line, { size: 8.5, color: row.total === 0 ? FAINT : INK }));
    report.y += height;
    doc.line(LEFT, report.y, RIGHT, report.y, RULE);
  }
}

/** The transition schedule of NIST IR 8547 with the date of the scan. */
function timeline(report: Report, scannedAt: string): void {
  const { doc } = report;
  const date = new Date(scannedAt);
  const today = date.getUTCFullYear() + date.getUTCMonth() / 12;
  const from = Math.min(2026, date.getUTCFullYear());
  const to = Math.max(2039, date.getUTCFullYear() + 2);
  const at = (year: number): number => LEFT + ((year - from) / (to - from)) * WIDTH;
  const bar = report.y + 24;
  const bands = [
    { start: from, end: 2031, fill: NEUTRAL, label: 'Allowed', detail: 'until the end of 2030' },
    { start: 2031, end: 2036, fill: WARNING, label: 'Deprecated', detail: '2031 to 2035, at your own risk' },
    { start: 2036, end: to, fill: CRITICAL, label: 'Disallowed', detail: 'from 2036' },
  ];
  for (const { start, end, fill, label, detail } of bands) {
    doc.rect(at(start), bar, at(end) - at(start) - 2, 9, { fill });
    doc.text(at(start), bar + 24, label, { font: 'bold', size: 10, color: INK });
    doc.text(at(start), bar + 37, detail, { size: 8.5, color: MUTED });
  }
  const x = Math.min(Math.max(at(today), LEFT + 0.75), RIGHT);
  doc.line(x, bar - 14, x, bar + 13, INK, 1.5);
  const label = `Scan date, ${scannedAt.slice(0, 10)}`;
  const isLate = x + 6 + textWidth(label, 'regular', 8.5) > RIGHT;
  doc.text(isLate ? x - 6 - textWidth(label, 'regular', 8.5) : x + 6, bar - 7, label, { size: 8.5, color: INK });
  report.y = bar + 52;
}

function phase(report: Report, { name, when, reason, items }: RoadmapPhase): void {
  const { doc } = report;
  const columns = { places: LEFT + 232, deadline: LEFT + 286, target: LEFT + 400 };
  const rows = items.map((item) => ({
    ...item,
    titleLines: wrapWidth(item.title, 'regular', 9.5, 220),
    subjectLines: wrapWidth(item.subjects.slice(0, 6).join(', ') + (item.subjects.length > 6 ? ` and ${item.subjects.length - 6} more` : ''), 'regular', 8, 220),
    deadlineLines: wrapWidth(item.deadline, 'regular', 8.5, 106),
    targetLines: wrapWidth(item.targets.map(keep).join(', '), 'regular', 8.5, RIGHT - columns.target),
  }));
  const heightOf = (row: (typeof rows)[number]): number => 10 + Math.max(row.titleLines.length * 12 + row.subjectLines.length * 10, Math.max(row.deadlineLines.length, row.targetLines.length) * 11 + 2);
  report.ensure(78 + (rows[0] ? heightOf(rows[0]) : 0));
  report.y += 24;
  doc.text(LEFT, report.y, name, { font: 'bold', size: 13, color: INK });
  doc.text(LEFT + textWidth(name, 'bold', 13) + 10, report.y, when, { size: 10, color: MUTED });
  report.y += 4;
  report.paragraph(reason, { size: 9.5, color: MUTED });
  if (rows.length === 0) {
    report.y += 4;
    report.paragraph('Nothing was found for this phase.', { size: 9.5 });
    return;
  }
  const header = (): void => report.columns([[LEFT, 'What to replace'], [columns.places, 'Places'], [columns.deadline, 'NIST status'], [columns.target, 'Move to']]);
  header();
  for (const row of rows) {
    const height = heightOf(row);
    if (report.y + height > BOTTOM) {
      report.newPage();
      header();
    }
    const y = report.y + 14;
    row.titleLines.forEach((line, index) => doc.text(LEFT, y + index * 12, line, { size: 9.5, color: INK }));
    row.subjectLines.forEach((line, index) => doc.text(LEFT, y + row.titleLines.length * 12 - 1 + index * 10, line, { size: 8, color: MUTED }));
    doc.text(columns.places, y, String(row.count), { size: 9.5, color: INK });
    row.deadlineLines.forEach((line, index) => doc.text(columns.deadline, y + index * 11, line, { size: 8.5, color: INK }));
    row.targetLines.forEach((line, index) => doc.text(columns.target, y + index * 11, line, { size: 8.5, color: INK }));
    report.y += height;
    doc.line(LEFT, report.y, RIGHT, report.y, RULE);
  }
}

interface FindingGroup {
  first: Finding;
  places: string[];
}

/** One entry per rule. What can be attacked today comes before what has a deadline. */
function groupFindings(result: ScanResult): FindingGroup[] {
  const now = new Date(result.scannedAt);
  const groups = new Map<string, FindingGroup & { isMigration: boolean }>();
  for (const finding of evidenceOf(result)) {
    if (finding.severity !== 'CRITICAL' && finding.severity !== 'HIGH') continue;
    const key = `${finding.ruleId}\0${finding.severity}`;
    const group = groups.get(key) ?? { first: finding, places: [], isMigration: transitionFor(finding.ruleId, finding.subject, now)?.status === 'acceptable' };
    group.places.push(`${finding.file}:${finding.line}`);
    groups.set(key, group);
  }
  return [...groups.values()].sort((a, b) => severityRank(a.first.severity) - severityRank(b.first.severity) || Number(a.isMigration) - Number(b.isMigration) || b.places.length - a.places.length);
}

const CODE_SIZE = 8;
const CODE_LINE = 11.5;

function findingBlock(report: Report, { first, places }: FindingGroup, posture: Posture, now: Date): void {
  const { doc } = report;
  const { snippet } = first;
  const controls = controlLabels(first, posture, now);
  const indent = Math.min(...snippet.lines.filter((line) => line.trim()).map((line) => line.length - line.trimStart().length), 40);
  const titleLines = wrapWidth(`${first.title}${first.subject ? ` (${first.subject})` : ''}`, 'bold', 11.5, WIDTH - 130);
  const where = `${first.file}:${first.line}`;
  const codeHeight = 22 + snippet.lines.length * CODE_LINE + 8;
  // The title, the code and the start of the text belong together.
  report.ensure(20 + titleLines.length * 15 + codeHeight + 60);

  report.y += 16;
  report.mark(first.severity, LEFT, report.y - 8.5, 10);
  titleLines.forEach((line, index) => doc.text(LEFT + 16, report.y + index * 15, line, { font: 'bold', size: 11.5, color: INK }));
  const amount = `${capitalize(first.severity)}, ${plural(places.length, 'place')}`;
  doc.text(RIGHT - textWidth(amount, 'regular', 9.5), report.y, amount, { size: 9.5, color: MUTED });
  report.y += (titleLines.length - 1) * 15 + 9;

  doc.rect(LEFT, report.y, WIDTH, codeHeight, { fill: SURFACE }, 4);
  doc.text(LEFT + 10, report.y + 14, fitWidth(where, 'bold', 8.5, WIDTH - 20), { font: 'bold', size: 8.5, color: INK });
  const digits = String(snippet.startLine + snippet.lines.length).length;
  snippet.lines.forEach((line, index) => {
    const number = snippet.startLine + index;
    const y = report.y + 22 + index * CODE_LINE;
    if (number === snippet.highlight) {
      doc.rect(LEFT, y, WIDTH, CODE_LINE, { fill: LIGHT.brandSoft });
      doc.rect(LEFT, y, 2.5, CODE_LINE, { fill: LIGHT.brand });
    }
    doc.text(LEFT + 10, y + 8.5, String(number).padStart(digits), { font: 'mono', size: CODE_SIZE, color: FAINT });
    const code = LEFT + 20 + digits * CODE_SIZE * 0.6;
    doc.text(code, y + 8.5, fitWidth(line.slice(indent), 'mono', CODE_SIZE, RIGHT - 10 - code), { font: 'mono', size: CODE_SIZE, color: INK });
  });
  report.y += codeHeight;

  const part = (heading: string, texts: readonly string[], numbered = false): void => {
    report.ensure(30);
    report.y += 13;
    doc.text(LEFT, report.y, heading, { font: 'bold', size: 9, color: INK });
    report.y += 1;
    texts.forEach((text, index) => report.paragraph(text, { size: 9.5, ...(numbered ? { label: `${index + 1}.` } : {}) }));
  };
  part('Business impact', [businessImpact(first, now)]);
  const fix = first.fix.slice(0, 3);
  part('Recommended fix', first.replacement ? [`Move to ${first.replacement}.`, ...fix.slice(0, 2)] : fix, true);
  const others = places.slice(1).filter((entry) => entry !== where);
  if (others.length > 0) part('Also in', [`${others.slice(0, 4).join(', ')}${others.length > 4 ? ` and ${plural(others.length - 4, 'more place')}` : ''}`]);
  if (controls.length > 0) part('Controls', [controls.join('. ')]);
  report.y += 10;
  doc.line(LEFT, report.y, RIGHT, report.y, RULE);
}

function otherFindings(report: Report, groups: readonly FindingGroup[]): void {
  if (groups.length === 0) return;
  const { doc } = report;
  const columns = { places: LEFT + 290, example: LEFT + 330 };
  report.ensure(90);
  report.y += 26;
  doc.text(LEFT, report.y, 'Other critical and high findings', { font: 'bold', size: 13, color: INK });
  report.y += 4;
  const header = (): void => report.columns([[LEFT, 'Finding'], [columns.places, 'Places'], [columns.example, 'First place']]);
  header();
  for (const { first, places } of groups.slice(0, MAX_OTHERS)) {
    const lines = wrapWidth(first.title, 'regular', 9.5, 268);
    const height = 6 + lines.length * 12;
    if (report.y + height > BOTTOM) {
      report.newPage();
      header();
    }
    const y = report.y + 12;
    report.mark(first.severity, LEFT, y - 7.5, 8.5);
    lines.forEach((line, index) => doc.text(LEFT + 14, y + index * 12, line, { size: 9.5, color: INK }));
    doc.text(columns.places, y, String(places.length), { size: 9.5, color: INK });
    doc.text(columns.example, y, fitStart(places[0] as string, 8.5, RIGHT - columns.example), { size: 8.5, color: MUTED });
    report.y += height;
    doc.line(LEFT, report.y, RIGHT, report.y, RULE);
  }
  if (groups.length > MAX_OTHERS) report.paragraph(`${plural(groups.length - MAX_OTHERS, 'more kind')} in the HTML dashboard.`, { size: 9.5, color: MUTED });
}

/** Shortens a path at its start, because its end names the file. */
function fitStart(text: string, size: number, width: number): string {
  if (textWidth(text, 'regular', size) <= width) return text;
  let start = Math.max(0, text.length - 200);
  while (textWidth(`…${text.slice(start)}`, 'regular', size) > width) start++;
  return `…${text.slice(start)}`;
}

/** Builds the audit report for people who decide, not for people who fix: a verdict, the controls, a plan and the worst findings. */
export function buildPdf(result: ScanResult, posture: Posture): Buffer {
  const report = new Report(result);
  cover(report, result);
  matrix(report, posture);

  report.section(
    'Quantum migration roadmap',
    'A large quantum computer will break RSA, elliptic-curve and Diffie-Hellman cryptography at every key size. NIST retires them on this schedule (NIST IR 8547, October 2026).',
  );
  timeline(report, result.scannedAt);
  for (const entry of buildRoadmap(result)) phase(report, entry);

  const groups = groupFindings(result);
  const critical = groups.filter(({ first }) => first.severity === 'CRITICAL').slice(0, MAX_CRITICAL);
  const shown = [...critical, ...groups.filter(({ first }) => first.severity === 'HIGH').slice(0, MAX_FINDINGS - critical.length)];
  const total = groups.reduce((sum, { places }) => sum + places.length, 0);
  report.section(
    'Critical and high findings',
    groups.length === 0
      ? 'There are none. Findings of lower severity are in the HTML dashboard.'
      : `${plural(total, 'finding')} of ${plural(groups.length, 'kind')}. ${groups.length > shown.length ? `The ${shown.length} most important kinds are shown with an example, and the others in a table.` : 'Each kind is shown with one example.'} The HTML dashboard lists every place.`,
  );
  const now = new Date(result.scannedAt);
  for (const group of shown) findingBlock(report, group, posture, now);
  otherFindings(report, groups.filter((group) => !shown.includes(group)));

  const notes = coverageNotes(result);
  report.ensure(150);
  report.y += 26;
  report.doc.bookmark('Scope and limits', report.y - 16);
  report.doc.text(LEFT, report.y, 'Scope and limits', { font: 'bold', size: 13, color: INK });
  report.y += 4;
  for (const text of [
    'QrypSol read the files of the project on this machine and sent nothing anywhere. It looks for known patterns. It does not run the application, and it does not check company processes, so it cannot replace an audit or a penetration test.',
    'Grades run from A+ to F. An open critical finding caps a grade at 59 of 100, a high one at 79. Repeats of the same problem cost less than new kinds of problems.',
    ...notes,
  ]) {
    report.y += 5;
    report.paragraph(text, { size: 9.5 });
  }
  report.footers();
  return report.doc.toBuffer();
}
