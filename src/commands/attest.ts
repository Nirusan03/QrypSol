import { promises as fs } from 'node:fs';
import path from 'node:path';
import chalk from 'chalk';
import { type Attestation, serialize } from '../attest/attestation.js';
import { attest, type CommitScan, scanCommit } from '../attest/create.js';
import { keyId, newKey, readPrivateKey, type SigningKey, signingName } from '../attest/keys.js';
import { UserError } from '../engine/errors.js';
import { OUTPUT_FILES } from '../engine/outputs.js';
import type { Severity } from '../engine/types.js';
import { tryGit, withoutPrograms } from '../guard/git.js';
import { describeAttestation } from '../reporters/attestation.js';
import { banner, reportList } from '../reporters/terminal.js';
import { color, command, remark, symbols, textWidth } from '../ui/terminal.js';
import type { NewKeyType } from './defaults.js';
import { applyGate } from './gate.js';
import { writeFiles } from './output.js';
import { loadPacks } from './rules.js';
import { startSpinner } from './spinner.js';

export interface AttestCommandOptions {
  /** Private key to sign with. */
  key?: string;
  /** Makes a new key and keeps it in this file. */
  generateKey?: string;
  algorithm: NewKeyType;
  output: string;
  commit?: string;
  rules?: string[];
  /** Overrides `failOn` in .qrypsolrc.json. Nothing is signed when the gate fails. */
  failOn?: Severity;
}

async function keyFor({ key, generateKey, algorithm }: AttestCommandOptions): Promise<{ key: SigningKey; created?: string }> {
  if (key !== undefined && generateKey !== undefined) throw new UserError('Use --key for a key that you have, or --generate-key for a new one, and not both.');
  if (key !== undefined) {
    const pem = await fs.readFile(key, 'utf8').catch((error: NodeJS.ErrnoException) => {
      throw new UserError(`Cannot read the key ${key}: ${error.code ?? error.message}`);
    });
    return { key: readPrivateKey(pem, key) };
  }
  const created = newKey(algorithm);
  if (generateKey === undefined) return { key: created };
  await fs.mkdir(path.dirname(path.resolve(generateKey)), { recursive: true });
  // `wx` refuses to replace a file, because an old key cannot be made again.
  await fs.writeFile(generateKey, created.privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600, flag: 'wx' }).catch((error: NodeJS.ErrnoException) => {
    throw new UserError(error.code === 'EEXIST' ? `${generateKey} already exists. Use it with --key ${generateKey}, or choose another name.` : `Cannot write ${generateKey}: ${error.code ?? error.message}`);
  });
  return { key: created, created: generateKey };
}

/** Whether `git add` would take this file. Git is asked from its folder, because one folder can have several names. */
function isOpenToGit(file: string): boolean {
  const { dir, base } = path.parse(path.resolve(file));
  return tryGit(dir, ['rev-parse', '--is-inside-work-tree']) === 'true' && tryGit(dir, ['check-ignore', '--quiet', `./${base}`]) === undefined;
}

function notesFor({ root, commit }: CommitScan, { created, options, attestation }: { created: string | undefined; options: AttestCommandOptions; attestation: Attestation }): string[] {
  const notes: string[] = [];
  if (options.key === undefined && created === undefined) notes.push('A new key was used once and not kept. To sign the next one with the same key, add --generate-key <file> now and --key <file> after that.');
  if (created !== undefined) notes.push(`${created} is your private key. Whoever has it can sign in your name.${isOpenToGit(created) ? ' It is inside a repository and Git does not ignore it, so add it to .gitignore or move it now.' : ''}`);
  if (tryGit(root, ['rev-parse', '--verify', '--quiet', 'HEAD^{commit}']) === commit && tryGit(root, [...withoutPrograms(root), 'status', '--porcelain', '--untracked-files=no', '--ignore-submodules=all'])) notes.push('You have changes that are not committed. They are not part of this result, which is about the commit.');
  if (attestation.signature.algorithm === 'Ed25519') notes.push('Ed25519 is safe today, and not against a large quantum computer. With Node.js 24.7 or later you can use --algorithm ml-dsa-65.');
  return notes;
}

/** Returns whether the gate failed. Nothing is written then. */
export async function runAttest(target: string, options: AttestCommandOptions): Promise<boolean> {
  console.log(banner());
  // Read first, so a wrong name does not cost a scan.
  const packs = await loadPacks(options.rules);
  if (options.key !== undefined && options.generateKey !== undefined) await keyFor(options);
  const spinner = startSpinner('Reading the commit');
  let scanned: CommitScan;
  try {
    let lastUpdate = 0;
    scanned = await scanCommit(target, {
      packs,
      ...(options.commit === undefined ? {} : { commit: options.commit }),
      onProgress: (files, file) => {
        if (Date.now() - lastUpdate < 80) return;
        lastUpdate = Date.now();
        spinner.text = `Scanning ${files} files  ${chalk.dim(file.slice(-60))}`;
      },
    });
  } finally {
    spinner.stop();
  }
  const failOn = options.failOn ?? scanned.result.failOn;
  if (applyGate(scanned.result.findings, failOn)) {
    console.log('Nothing was signed, because an attestation says that the gate was passed. Run qrypsol scan to see the findings.');
    return true;
  }
  if (failOn) console.log('');

  const { key, created } = await keyFor(options);
  const { attestation, cbom } = attest(scanned, key, failOn);
  const reports = await writeFiles(options.output, [
    { label: 'Attestation', name: OUTPUT_FILES.attestation, content: serialize(attestation) },
    { label: 'Public key', name: OUTPUT_FILES.attestationKey, content: key.publicKey.export({ type: 'spki', format: 'pem' }) as string },
    { label: 'CBOM', name: OUTPUT_FILES.cbom, content: cbom },
  ]);
  const [file, publicKey] = reports;
  console.log(
    [
      `${color.good.bold(`${symbols.ok} Signed`)} with ${signingName(key.publicKey)}`,
      '',
      ...describeAttestation(attestation),
      '',
      reportList(reports),
      '',
      `To check it: ${chalk.bold(command(`verify ${file?.path ?? ''} --key ${publicKey?.path ?? ''}`))}`,
      `Give others the public key in another way than the file, for example on your website. Its name is ${keyId(key.publicKey).slice(0, 23)}...`,
      '',
      ...notesFor(scanned, { created, options, attestation }).map((note) => remark(note, textWidth(process.stdout.columns))),
    ].join('\n'),
  );
  return false;
}
