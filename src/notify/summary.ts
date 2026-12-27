import { FRAMEWORKS, type FrameworkId } from '../compliance/frameworks.js';
import type { ControlStatus, Posture } from '../compliance/posture.js';
import { severityRank } from '../engine/scorer.js';
import { stripControl } from '../engine/text.js';
import { type ScanResult, SEVERITIES, type Severity } from '../engine/types.js';
import { VERSION } from '../version.js';

/**
 * Everything a notification can contain. The type is the guard: it has no place for code, file names, paths or the
 * text of a finding, so no payload can leak them.
 */
export interface NotifySummary {
  /** Name of the scanned folder. */
  project: string;
  /** Set in CI, such as `acme/shop`. */
  repository?: string;
  scannedAt: string;
  filesScanned: number;
  scores: ScanResult['scores'];
  counts: Record<Severity, number>;
  compliance: { framework: FrameworkId; name: string; status: ControlStatus; controls: Record<ControlStatus, number> }[];
  /** The rules with the most severe and most frequent findings. */
  topRules: { ruleId: string; severity: Severity; count: number }[];
  gate: { threshold?: Severity; failed: boolean };
  qrypsolVersion: string;
}

const TOP_RULES = 5;

export function summarize({ target, scannedAt, coverage, scores, findings }: ScanResult, posture: Posture, gate: NotifySummary['gate'], env: NodeJS.ProcessEnv): NotifySummary {
  const rules = new Map<string, NotifySummary['topRules'][number]>();
  for (const { ruleId, severity } of findings) {
    const rule = rules.get(ruleId) ?? { ruleId, severity, count: 0 };
    if (severityRank(severity) < severityRank(rule.severity)) rule.severity = severity;
    rule.count++;
    rules.set(ruleId, rule);
  }
  const repository = env['GITHUB_REPOSITORY'] ?? env['CI_PROJECT_PATH'] ?? env['BITBUCKET_REPO_FULL_NAME'];
  return {
    project: stripControl(target),
    ...(repository ? { repository: stripControl(repository) } : {}),
    scannedAt,
    filesScanned: coverage.filesScanned,
    scores,
    counts: Object.fromEntries(SEVERITIES.map((severity) => [severity, findings.filter((finding) => finding.severity === severity).length])) as Record<Severity, number>,
    compliance: posture.frameworks.map(({ id, status, summary }) => ({ framework: id, name: FRAMEWORKS[id].name, status, controls: summary })),
    topRules: [...rules.values()].sort((a, b) => severityRank(a.severity) - severityRank(b.severity) || b.count - a.count).slice(0, TOP_RULES),
    gate,
    qrypsolVersion: VERSION,
  };
}
