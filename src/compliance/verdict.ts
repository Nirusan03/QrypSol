import { type Finding, type ScanResult, SEVERITIES } from '../engine/types.js';
import { transitionFor } from './nist.js';
import { evidenceOf } from './posture.js';

export type RiskLevel = 'Critical risk' | 'High risk' | 'Moderate risk' | 'Low risk' | 'Migration needed' | 'No problems found' | 'Nothing was checked';

export interface Verdict {
  level: RiskLevel;
  /** Short paragraphs for people who do not write code. */
  text: string[];
  /** What to do first, at most three steps. */
  steps: string[];
}

const LEVELS = { CRITICAL: 'Critical risk', HIGH: 'High risk', MEDIUM: 'Moderate risk', LOW: 'Low risk' } as const;

const count = (total: number, one: string, many = `${one}s`): string => `${total} ${total === 1 ? one : many}`;
const list = (items: readonly string[]): string => (items.length < 2 ? items.join('') : `${items.slice(0, -1).join(', ')} and ${items.at(-1)}`);

const isSecret = ({ ruleId }: Finding): boolean => ruleId.startsWith('secret/') || ruleId === 'iac/hardcoded-secret';

/** Sums up a scan in plain English. Cryptography that NIST still allows is a project with a deadline, not a risk of today. */
export function verdictFor(result: ScanResult): Verdict {
  if (result.coverage.filesScanned === 0) return { level: 'Nothing was checked', text: ['No text files were found, so this report says nothing about the project. Check the path that was scanned.'], steps: [] };
  const now = new Date(result.scannedAt);
  const evidence = evidenceOf(result);
  const isMigration = ({ ruleId, subject }: Finding): boolean => transitionFor(ruleId, subject, now)?.status === 'acceptable';
  const today = evidence.filter((finding) => !isMigration(finding));
  const migration = evidence.filter(isMigration);
  if (evidence.length === 0) return { level: 'No problems found', text: ['No rule matched the scanned files. QrypSol checks known patterns, so this lowers the risk but does not prove that the project is secure.'], steps: ['Run the scan on every change, so that new problems are found early.'] };

  const totals = SEVERITIES.map((severity) => [severity, evidence.filter((finding) => finding.severity === severity).length] as const).filter(([, total]) => total > 0);
  const text = [`The scan found ${count(evidence.length, 'problem')}: ${list(totals.map(([severity, total]) => `${total} ${severity.toLowerCase()}`))}.`];

  const secrets = today.filter(isSecret).length;
  if (secrets > 0) text.push(`${count(secrets, 'credential is', 'credentials are')} readable in the files. Whoever gets a copy of the code can use ${secrets === 1 ? 'it' : 'them'}, so replace ${secrets === 1 ? 'it' : 'them'} first.`);
  const code = today.filter(({ ruleId, severity }) => ruleId.startsWith('web/') && (severity === 'CRITICAL' || severity === 'HIGH')).length;
  if (code > 0) text.push(`${count(code, 'place')} in the code can let an attacker run commands, read the data of other users or listen in.`);
  const broken = [...new Set(today.filter(({ category, severity }) => category === 'quantum' && severity !== 'LOW').flatMap(({ subject = '' }) => subject.split(', ')).filter((name) => /^(?:MD5|SHA-1|RC4|3?DES|RSA-\d+|DSA|SSLv\d|TLS 1\.[01])$/.test(name)))];
  if (broken.length > 0) text.push(`Some of the cryptography is already broken or no longer allowed: ${list(broken.slice(0, 5))}.`);
  if (migration.length > 0) {
    text.push(`${count(migration.length, 'use', 'uses')} of today's public-key cryptography ${migration.length === 1 ? 'is' : 'are'} still allowed, but a large quantum computer would break ${migration.length === 1 ? 'it' : 'them'}. NIST deprecates these algorithms after 2030 and disallows them after 2035.`);
  }
  const worst = SEVERITIES.find((severity) => today.some((finding) => finding.severity === severity));
  const level = worst && !(worst === 'LOW' && migration.length > 0) ? LEVELS[worst] : 'Migration needed';
  const urgent = today.filter((finding) => (finding.severity === 'CRITICAL' || finding.severity === 'HIGH') && !isSecret(finding)).length;
  const steps = [
    ...(secrets > 0 ? [`Cancel the ${secrets === 1 ? 'credential' : `${secrets} credentials`} at the provider, issue new ones, and move them out of the code.`] : []),
    ...(urgent > 0 ? [`Fix the other ${count(urgent, 'critical or high problem')} that can be attacked today. This report lists the most important ones.`] : []),
    ...(migration.length > 0 ? ['Name an owner for the quantum migration, and start with the encryption of data in transit.'] : []),
    ...(secrets + urgent + migration.length === 0 ? ['Fix the remaining findings as part of normal work.'] : []),
  ];
  return { level, text, steps };
}
