import { stripControl } from '../engine/text.js';
import { type Finding, SEVERITIES, type Severity } from '../engine/types.js';

/** All findings of one rule with the same severity. */
export interface Problem {
  severity: Severity;
  /** The first of them, for its texts. */
  finding: Finding;
  findings: Finding[];
  /** `file:line` of each. */
  places: string[];
}

/** One entry for each rule and severity. A leaked key works today, so at the same severity it comes before a quantum problem. */
export function problemsIn(findings: readonly Finding[]): Problem[] {
  const problems = new Map<string, Problem>();
  for (const finding of findings) {
    const key = `${finding.severity} ${finding.ruleId}`;
    const place = `${stripControl(finding.file)}:${finding.line}`;
    const known = problems.get(key);
    if (known) {
      known.places.push(place);
      known.findings.push(finding);
    } else {
      problems.set(key, { severity: finding.severity, finding, findings: [finding], places: [place] });
    }
  }
  const isQuantum = ({ finding }: Problem): number => Number(finding.category === 'quantum');
  return [...problems.values()].sort((a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity) || isQuantum(a) - isQuantum(b));
}
