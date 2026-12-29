import { createHash } from 'node:crypto';
import { promises as fs } from 'node:fs';
import path from 'node:path';
import { UserError } from '../engine/errors.js';
import { scan, type ScanRun } from '../engine/index.js';
import type { RulePack } from '../engine/policy/rules.js';
import { RULES } from '../engine/rules/catalog.js';
import { SEVERITIES, type Severity } from '../engine/types.js';
import { OFFLINE, repositoryRoot, tryGit } from '../guard/git.js';
import { buildCbom } from '../reporters/cbom.js';
import { VERSION } from '../version.js';
import { type Attestation, PREDICATE_TYPE, signStatement, STATEMENT_TYPE, type Statement } from './attestation.js';
import { loadCommit } from './commit.js';
import type { SigningKey } from './keys.js';

export interface AttestOptions {
  /** The commit to certify. */
  commit?: string;
  packs?: readonly RulePack[];
  onProgress?: (files: number, file: string) => void;
}

export interface Attested {
  attestation: Attestation;
  /** The CBOM whose hash is signed, as it has to be written. */
  cbom: string;
  result: ScanRun;
}

export interface CommitScan {
  root: string;
  commit: string;
  /** Folder inside the repository. */
  within: string;
  result: ScanRun;
}

const sha256 = (text: string): string => createHash('sha256').update(text).digest('hex');

/** `qrypsol harden`, `agent-audit` and `certs` have rules of their own, which a scan does not run. */
export const scanRules = (): string[] => Object.keys(RULES).filter((rule) => !/^(?:iac|agent|cert)\//.test(rule));

/** Scans the files of a commit, straight from Git. */
export async function scanCommit(target: string, { commit = 'HEAD', packs = [], onProgress }: AttestOptions = {}): Promise<CommitScan> {
  const stat = await fs.stat(target).catch(() => null);
  if (!stat?.isDirectory()) throw new UserError(`${target} is not a folder. Pass the folder of a Git repository.`);
  const folder = await fs.realpath(target);
  const root = path.resolve(repositoryRoot(folder));
  const id = commit.startsWith('-') ? undefined : tryGit(root, ['rev-parse', '--verify', '--quiet', `${commit}^{commit}`], OFFLINE);
  if (!id) throw new UserError(commit === 'HEAD' ? 'This repository has no commits yet. An attestation is about a commit, so commit your work first.' : `There is no commit called ${commit} here.`);
  const within = path.relative(await fs.realpath(root), folder).split(path.sep).join('/');
  const result = await scan(folder, { load: () => loadCommit(root, id, within), packs, ...(onProgress ? { onProgress } : {}) });
  if (result.coverage.filesScanned === 0) throw new UserError(`The commit has no files to check in ${within || 'this repository'}.`);
  return { root, commit: id, within, result };
}

/** Puts the result of a scan into a statement and signs it. */
export function attest({ commit, within, result, root }: CommitScan, key: SigningKey, failOn?: Severity): Attested {
  const cbom = `${JSON.stringify(buildCbom(result), null, 2)}\n`;
  const { components } = JSON.parse(cbom) as { components: unknown[] };
  const { coverage, findings, scores } = result;
  const statement: Statement = {
    _type: STATEMENT_TYPE,
    subject: [{ name: path.basename(within || root), digest: { gitCommit: commit } }],
    predicateType: PREDICATE_TYPE,
    predicate: {
      tool: { name: 'qrypsol', version: VERSION },
      createdAt: result.scannedAt,
      path: within,
      grades: { security: scores.security, quantum: scores.quantum },
      findings: Object.fromEntries(SEVERITIES.map((severity) => [severity.toLowerCase(), findings.filter((finding) => finding.severity === severity).length])) as Statement['predicate']['findings'],
      filesScanned: coverage.filesScanned,
      rules: { active: scanRules().filter((rule) => !coverage.disabledRules.includes(rule)).length, disabled: coverage.disabledRules, packs: (coverage.policy?.packs ?? []).map(({ name, rules, sha256: hash }) => ({ name, rules, sha256: hash })) },
      hidden: { suppressed: coverage.suppressed, excluded: coverage.excluded },
      cbom: { sha256: sha256(cbom), components: components.length },
      ...(failOn ? { gate: { failOn: failOn.toLowerCase() as Lowercase<Severity>, passed: true as const } } : {}),
    },
  };
  return { attestation: signStatement(statement, key), cbom, result };
}
