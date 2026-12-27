import { VERSION } from '../version.js';
import { UserError } from './errors.js';
import { severityRank } from './scorer.js';
import { type Finding, type ScanResult, SEVERITIES, type Severity } from './types.js';

export { BASELINE_FILE } from './outputs.js';

const FORMAT_VERSION = 1;

/** One line of the file. The rule and the path are for people who review it. Only the rest is compared. */
interface BaselineEntry {
  file: string;
  ruleId: string;
  severity: Severity;
  fingerprint: string;
  /** How often equal lines occur in the file. */
  count: number;
}

export type Baseline = ReadonlyMap<string, { severity: Severity; count: number }>;

/** Records the current findings. The result holds hashes, rule IDs and paths, but no code. */
export function createBaseline({ findings }: ScanResult): string {
  const entries = new Map<string, BaselineEntry>();
  for (const { file, ruleId, severity, fingerprint } of findings) {
    const entry = entries.get(fingerprint);
    if (!entry) entries.set(fingerprint, { file, ruleId, severity, fingerprint, count: 1 });
    else {
      entry.count++;
      if (severityRank(severity) < severityRank(entry.severity)) entry.severity = severity;
    }
  }
  const order = (entry: BaselineEntry): string => `${entry.file}\0${entry.ruleId}\0${entry.fingerprint}`;
  const sorted = [...entries.values()].sort((a, b) => (order(a) < order(b) ? -1 : 1));
  // One entry per line keeps the diff of an updated baseline short.
  const lines = sorted.map(({ file, ruleId, severity, fingerprint, count }) => {
    const fields = { file, ruleId, severity, fingerprint, count };
    return `    { ${Object.entries(fields).map(([key, value]) => `${JSON.stringify(key)}: ${JSON.stringify(value)}`).join(', ')} }`;
  });
  return `{
  "version": ${FORMAT_VERSION},
  "tool": "qrypsol ${VERSION}",
  "created": "${new Date().toISOString()}",
  "findings": [${lines.length > 0 ? `\n${lines.join(',\n')}\n  ` : ''}]
}
`;
}

function isEntry(value: unknown): value is BaselineEntry {
  const { fingerprint, severity, count } = (value ?? {}) as Partial<Record<keyof BaselineEntry, unknown>>;
  return typeof fingerprint === 'string' && SEVERITIES.includes(severity as Severity) && Number.isSafeInteger(count) && (count as number) > 0;
}

/** Strict, because a baseline that is half understood would hide new findings or fail every build. */
export function parseBaseline(text: string, name: string): Baseline {
  let raw: unknown;
  try {
    raw = JSON.parse(text);
  } catch (error) {
    throw new UserError(`${name} is not valid JSON. ${(error as Error).message}`);
  }
  const { version, findings } = (raw ?? {}) as { version?: unknown; findings?: unknown };
  const damaged = new UserError(`${name} is not a QrypSol baseline. Create one with: qrypsol baseline create`);
  if (!Array.isArray(findings)) throw damaged;
  if (version !== FORMAT_VERSION) throw new UserError(`${name} has version ${String(version)}, and this QrypSol reads version ${FORMAT_VERSION}. Update QrypSol, or run qrypsol baseline create again.`);
  const baseline = new Map<string, { severity: Severity; count: number }>();
  for (const entry of findings) {
    if (!isEntry(entry)) throw damaged;
    baseline.set(entry.fingerprint, { severity: entry.severity, count: entry.count });
  }
  return baseline;
}

/** Removes the findings that the baseline knows. The scores stay, because the old problems are still there. */
export function applyBaseline<T extends ScanResult>(result: T, baseline: Baseline): T {
  const left = new Map([...baseline].map(([key, { count }]) => [key, count]));
  let known = 0;
  const isNew = ({ fingerprint, severity }: Finding): boolean => {
    const entry = baseline.get(fingerprint);
    const available = left.get(fingerprint) ?? 0;
    // A finding that became more severe has to be looked at again.
    if (!entry || available === 0 || severityRank(severity) < severityRank(entry.severity)) return true;
    left.set(fingerprint, available - 1);
    known++;
    return false;
  };
  const findings = result.findings.filter(isNew);
  const fixed = [...left.values()].reduce((sum, count) => sum + count, 0);
  return { ...result, findings, coverage: { ...result.coverage, baseline: { known, fixed } } };
}
