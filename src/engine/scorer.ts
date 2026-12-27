import { sha256 } from './hash.js';
import { type Finding, type RawFinding, SEVERITIES, type Score, type Severity } from './types.js';

const WEIGHT: Record<Severity, number> = { CRITICAL: 25, HIGH: 12, MEDIUM: 5, LOW: 1.5 };
/** The best score possible while a finding of this severity is open. */
const CEILING: Record<Severity, number> = { CRITICAL: 59, HIGH: 79, MEDIUM: 92, LOW: 98 };

const GRADES: readonly [number, string][] = [
  [97, 'A+'],
  [93, 'A'],
  [90, 'A-'],
  [87, 'B+'],
  [83, 'B'],
  [80, 'B-'],
  [77, 'C+'],
  [73, 'C'],
  [70, 'C-'],
  [67, 'D+'],
  [63, 'D'],
  [60, 'D-'],
];

export const severityRank = (severity: Severity): number => SEVERITIES.indexOf(severity);

export function grade(score: number): string {
  return GRADES.find(([minimum]) => score >= minimum)?.[1] ?? 'F';
}

/** Keeps one finding per file, line and rule. The most severe wins and subjects are merged. */
export function dedupe(findings: readonly RawFinding[], defaultSeverity: (ruleId: string) => Severity): (RawFinding & { severity: Severity })[] {
  const unique = new Map<string, RawFinding & { severity: Severity }>();
  for (const finding of findings) {
    const severity = finding.severity ?? defaultSeverity(finding.ruleId);
    // Findings with their own text are about different things, even when they share a line.
    const key = `${finding.file}\0${finding.line}\0${finding.ruleId}\0${finding.text ? finding.subject : ''}`;
    const existing = unique.get(key);
    if (!existing) {
      unique.set(key, { ...finding, severity });
      continue;
    }
    if (severityRank(severity) < severityRank(existing.severity)) existing.severity = severity;
    if (finding.subject && !existing.subject?.split(', ').includes(finding.subject)) {
      existing.subject = existing.subject ? `${existing.subject}, ${finding.subject}` : finding.subject;
    }
    if (finding.mark) existing.mark = `${existing.mark ?? ''}${finding.mark}`;
  }
  return [...unique.values()];
}

/** Stable across runs as long as the finding stays on the same line. */
export function findingId(finding: RawFinding): string {
  return sha256(`${finding.ruleId}\0${finding.file}\0${finding.line}${finding.text ? `\0${finding.subject}` : ''}`).slice(0, 10);
}

/** Spacing does not matter, and neither does the comma that a new neighbour adds in a list. */
export const normalizeCode = (line: string): string => line.replace(/\s+/g, ' ').trim().replace(/,$/, '');

/** Identifies a finding across commits. `line` must already be redacted. */
export const fingerprint = ({ ruleId, file, subject = '', mark = '' }: RawFinding, line: string): string =>
  sha256([ruleId, file, subject, mark, normalizeCode(line)].join('\0')).slice(0, 32);

const isDependency = ({ ruleId }: Finding): boolean => ruleId.startsWith('deps/');

/** Most severe first. What the project does itself comes before what its dependencies do. */
export function compareFindings(a: Finding, b: Finding): number {
  return severityRank(a.severity) - severityRank(b.severity) || Number(isDependency(a)) - Number(isDependency(b)) || compare(a.ruleId, b.ruleId) || compare(a.file, b.file) || a.line - b.line;
}

const compare = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

/**
 * Starts at 100. Each rule costs its severity weight once, plus a logarithmic
 * amount for repeats, so one bad habit used 200 times does not hide every other
 * improvement. The worst open severity then caps the result.
 */
export function score(findings: readonly { ruleId: string; severity: Severity }[]): Score {
  if (findings.length === 0) return { score: 100, grade: grade(100) };
  const groups = new Map<string, { severity: Severity; count: number }>();
  for (const { ruleId, severity } of findings) {
    const key = `${ruleId}\0${severity}`;
    const group = groups.get(key) ?? { severity, count: 0 };
    group.count++;
    groups.set(key, group);
  }
  let penalty = 0;
  let ceiling = 100;
  for (const { severity, count } of groups.values()) {
    penalty += WEIGHT[severity] * (1 + Math.log2(count) / 2);
    ceiling = Math.min(ceiling, CEILING[severity]);
  }
  const value = Math.round(Math.max(0, Math.min(ceiling, 100 - penalty)));
  return { score: value, grade: grade(value) };
}
