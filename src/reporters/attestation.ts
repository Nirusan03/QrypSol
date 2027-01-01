import chalk from 'chalk';
import type { Attestation } from '../attest/attestation.js';
import { stripControl } from '../engine/text.js';
import { SEVERITIES, type Severity } from '../engine/types.js';
import { color, remark, scoreColor, symbols, textWidth } from '../ui/terminal.js';
import { plural } from './agents.js';

const row = (label: string, value: string): string => `  ${label.padEnd(18)}${value}`;

/** What an attestation says, for the command that writes it and for the one that checks it. Texts can come from a stranger. */
export function describeAttestation({ statement, signature }: Attestation): string[] {
  const [subject] = statement.subject;
  const { predicate } = statement;
  const { grades, findings, rules, hidden, cbom, gate, path } = predicate;
  const clean = (text: string): string => stripControl(text).slice(0, 120);
  const grade = ({ grade: letter, score }: { grade: string; score: number }): string => `${scoreColor(score).bold(clean(letter))} ${chalk.dim(`(${score} of 100)`)}`;
  const counts = SEVERITIES.flatMap((severity) => {
    const count = findings[severity.toLowerCase() as Lowercase<Severity>];
    return count > 0 ? [`${count} ${severity.toLowerCase()}`] : [];
  });
  return [
    row('Project', `${chalk.bold(clean(subject.name))}${path && path !== subject.name ? chalk.dim(` (${clean(path)})`) : ''}`),
    row('Commit', subject.digest.gitCommit),
    row('Checked', `${clean(predicate.createdAt)} ${chalk.dim(`with QrypSol ${clean(predicate.tool.version)}`)}`),
    row('Security hygiene', grade(grades.security)),
    row('Quantum readiness', grade(grades.quantum)),
    row('Findings', counts.length > 0 ? counts.join(', ') : 'none'),
    row('Rules', `${rules.active} built-in rules on ${plural(predicate.filesScanned, 'file')}${rules.packs.map(({ name, rules: count }) => `, ${count} from ${clean(String(name))}`).join('')}`),
    ...(gate ? [row('Gate', `no finding was ${clean(gate.failOn)}${gate.failOn === 'critical' ? '' : ' or worse'}`)] : []),
    row('CBOM', `${plural(cbom.components, 'component')}, sha256 ${clean(cbom.sha256).slice(0, 16)}...`),
    row('Signed with', `${clean(signature.algorithm)}, key ${clean(signature.keyId).slice(0, 23)}...`),
    ...(rules.disabled.length + hidden.suppressed + hidden.excluded > 0
      ? [row('Left out', [rules.disabled.length > 0 ? `${plural(rules.disabled.length, 'rule')} turned off` : '', hidden.suppressed > 0 ? `${plural(hidden.suppressed, 'finding')} hidden by comments` : '', hidden.excluded > 0 ? `${plural(hidden.excluded, 'file or folder', 'files or folders')} excluded` : ''].filter(Boolean).join(', '))]
      : []),
  ];
}

export function renderVerdict(attestation: Attestation, notes: readonly string[], columns?: number): string {
  const width = textWidth(columns);
  return [
    `${color.good.bold(`${symbols.ok} Valid`)}: the signature fits, and nothing in the file was changed.`,
    '',
    ...describeAttestation(attestation),
    '',
    ...[...notes, 'This proves that the owner of the key made this statement. Get the public key from a place you trust, and not from the same place as the file.'].map((note) => remark(note, width)),
  ].join('\n');
}
