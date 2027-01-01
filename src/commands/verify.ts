import { createHash } from 'node:crypto';
import { promises as fs } from 'node:fs';
import { verifyAttestation } from '../attest/attestation.js';
import { readPublicKey } from '../attest/keys.js';
import { UserError } from '../engine/errors.js';
import { renderVerdict } from '../reporters/attestation.js';
import { banner } from '../reporters/terminal.js';
import { color, symbols } from '../ui/terminal.js';

export interface VerifyCommandOptions {
  /** Public key in PEM format. */
  key: string;
  /** CBOM that has to be the signed one. */
  cbom?: string;
}

/** An attestation is a small file. Anything larger is something else. */
const MAX_BYTES = 1024 * 1024;

async function read(file: string): Promise<Buffer> {
  const stat = await fs.stat(file).catch(() => null);
  if (!stat?.isFile()) throw new UserError(`There is no file at ${file}.`);
  if (stat.size > 64 * MAX_BYTES) throw new UserError(`${file} is too large.`);
  return fs.readFile(file);
}

/** Returns whether the attestation is valid. Works without a network and without the project. */
export async function runVerify(file: string, { key, cbom }: VerifyCommandOptions): Promise<boolean> {
  console.log(banner());
  const [text, pem] = [await read(file), await read(key)];
  const refuse = (reason: string): boolean => {
    console.log(`${color.critical.bold(`${symbols.fail} Not valid`)}: ${reason}`);
    return false;
  };
  if (text.length > MAX_BYTES) return refuse('The file is too large for an attestation.');
  const verdict = verifyAttestation(text.toString('utf8'), readPublicKey(pem.toString('utf8'), key));
  if (!verdict.valid) return refuse(verdict.reason);
  const { attestation } = verdict;
  const notes: string[] = [];
  if (cbom !== undefined) {
    const digest = createHash('sha256').update(await read(cbom)).digest('hex');
    if (digest !== attestation.statement.predicate.cbom.sha256) return refuse(`The signature fits, but ${cbom} is not the CBOM that was signed.`);
    notes.push(`${cbom} is the CBOM that was signed.`);
  }
  console.log(renderVerdict(attestation, notes, process.stdout.columns));
  return true;
}
