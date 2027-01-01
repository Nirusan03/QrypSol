import { compareFindings } from '../engine/scorer.js';
import { type Finding, type ScanResult, SEVERITIES, type Severity } from '../engine/types.js';
import { FRAMEWORK_IDS, FRAMEWORKS, type FrameworkId } from './frameworks.js';
import { controlsFor, RULE_CONTROLS } from './mapping.js';
import { nistRules, transitionFor } from './nist.js';

/** `not-assessed` means that no rule looked at it, which is not the same as passed. */
export type ControlStatus = 'pass' | 'warn' | 'fail' | 'not-assessed';

export interface ControlResult {
  id: string;
  title: string;
  scope: string;
  status: ControlStatus;
  total: number;
  counts: Record<Severity, number>;
  /** Rules with findings, the most severe first. */
  rules: string[];
}

export interface FrameworkResult {
  id: FrameworkId;
  label: string;
  /** The worst status of its controls. */
  status: ControlStatus;
  summary: Record<ControlStatus, number>;
  controls: ControlResult[];
}

export interface Posture {
  frameworks: FrameworkResult[];
}

/** Said wherever a result is shown, because "pass" is easy to read as "compliant". */
export const POSTURE_NOTE = 'Pass means that no QrypSol rule found a problem. It is evidence for an audit, not a certification.';

/** Everything that counts for the controls: what the scan found, and what it found in infrastructure files. */
export const evidenceOf = ({ findings, infrastructure }: Pick<ScanResult, 'findings' | 'infrastructure'>): Finding[] =>
  infrastructure && infrastructure.findings.length > 0 ? [...findings, ...infrastructure.findings].sort(compareFindings) : [...findings];

const rulesFor = (framework: FrameworkId, control: string): string[] =>
  framework === 'nist' ? nistRules(control) : Object.entries(RULE_CONTROLS).flatMap(([rule, mapped]) => (mapped[framework].includes(control) ? [rule] : []));

/** Whether a rule had anything to look at in this scan. */
function wasChecked(rule: string, { coverage, infrastructure }: ScanResult): boolean {
  if (coverage.filesScanned === 0 || coverage.disabledRules.includes(rule)) return false;
  // These run in commands of their own.
  if (rule.startsWith('agent/') || rule.startsWith('cert/')) return false;
  if (rule.startsWith('iac/')) return infrastructure !== undefined && Object.keys(infrastructure.formats).length > 0;
  return !rule.startsWith('deps/') || coverage.manifests !== 0;
}

/** An algorithm with an end date is a task until that date, in every framework. Everything else goes by severity. */
function fails(framework: FrameworkId, { ruleId, subject, severity }: Finding, now: Date): boolean {
  const status = transitionFor(ruleId, subject, now)?.status;
  if (framework === 'nist') return status === 'disallowed' && severity !== 'LOW';
  return status !== 'acceptable' && (severity === 'CRITICAL' || severity === 'HIGH');
}

const worst = (summary: Record<ControlStatus, number>): ControlStatus => (['fail', 'warn', 'pass'] as const).find((status) => summary[status] > 0) ?? 'not-assessed';

/** Rates the controls of the given frameworks by the findings of a scan. */
export function assess(result: ScanResult, frameworks: readonly FrameworkId[]): Posture {
  const now = new Date(result.scannedAt);
  const evidence = evidenceOf(result).map((finding) => ({ finding, controls: controlsFor(finding.ruleId, finding.subject, now) }));
  return {
    frameworks: FRAMEWORK_IDS.filter((id) => frameworks.includes(id)).map((id) => {
      const summary: Record<ControlStatus, number> = { pass: 0, warn: 0, fail: 0, 'not-assessed': 0 };
      const controls = FRAMEWORKS[id].controls.map((control): ControlResult => {
        const found = evidence.flatMap(({ finding, controls: mapped }) => (mapped[id].includes(control.id) ? [finding] : []));
        const status: ControlStatus = found.some((finding) => fails(id, finding, now))
          ? 'fail'
          : found.length > 0
            ? 'warn'
            : rulesFor(id, control.id).some((rule) => wasChecked(rule, result))
              ? 'pass'
              : 'not-assessed';
        summary[status]++;
        return {
          ...control,
          status,
          total: found.length,
          counts: Object.fromEntries(SEVERITIES.map((severity) => [severity, found.filter((finding) => finding.severity === severity).length])) as Record<Severity, number>,
          rules: [...new Set(found.map(({ ruleId }) => ruleId))],
        };
      });
      return { id, label: FRAMEWORKS[id].label, status: worst(summary), summary, controls };
    }),
  };
}
