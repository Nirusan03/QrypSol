import path from 'node:path';
import { performance } from 'node:perf_hooks';
import { ALGORITHMS } from '../engine/algorithms.js';
import { finish } from '../engine/file.js';
import { fileKind } from '../engine/filetype.js';
import { scanSecrets } from '../engine/rules/secrets.js';
import { compareFindings } from '../engine/scorer.js';
import { stripControl } from '../engine/text.js';
import type { Finding, RawFinding, Severity } from '../engine/types.js';
import { loadTarget } from '../engine/walker.js';
import { BROKEN_HASHES } from './algorithms.js';
import { type CertItem, readCertFile } from './read.js';

export interface CertRun {
  target: string;
  scannedAt: string;
  durationMs: number;
  items: CertItem[];
  findings: Finding[];
  /** Files with a certificate or key in them. */
  files: number;
  /** Files with the right ending that hold something else, or a format that cannot be read. */
  unreadable: string[];
  suppressed: number;
  skippedLarge: number;
  excluded: number;
  disabledRules: string[];
  failOn?: Severity;
}

const CERT_FILE = /\.(?:pem|crt|cer|der|pub|key)$/i;
const DAY = 24 * 60 * 60 * 1000;
export const EXPIRING_DAYS = 30;
/** The last days on which NIST allows RSA and elliptic curves without a warning, and at all. */
const DEPRECATED_FROM = Date.UTC(2031, 0, 1);
const DISALLOWED_FROM = Date.UTC(2036, 0, 1);

/** `2030-05-01` */
export const day = (date: Date): string => date.toISOString().slice(0, 10);
export const daysLeft = (date: Date, now: Date): number => Math.floor((date.getTime() - now.getTime()) / DAY);

const KIND: Record<CertItem['kind'], string> = { certificate: 'certificate', 'public-key': 'public key', 'private-key': 'private key' };
export const labelOf = ({ kind, key, certificate }: CertItem): string => `${key?.name ?? 'Unknown'} ${KIND[kind]}${certificate ? ` of ${certificate.name}` : ''}`;

/** How far away the key is from what NIST allows. A certificate that ends before 2031 needs no change of its own. */
function quantumSeverity({ certificate }: CertItem): { severity: Severity; when: string } {
  if (!certificate) return { severity: 'MEDIUM', when: 'without an end date' };
  const end = certificate.notAfter.getTime();
  const until = `valid until ${day(certificate.notAfter)}`;
  if (end >= DISALLOWED_FROM) return { severity: 'HIGH', when: `${until}, after NIST disallows it` };
  if (end >= DEPRECATED_FROM) return { severity: 'MEDIUM', when: `${until}, after NIST deprecates it` };
  return { severity: 'LOW', when: until };
}

/** Curves with less than 112 bits of security. */
const SHORT_CURVE = /^(?:secp1\d\d|secp19\d|prime19\d|sect1\d\d|wap-wsg|P-192|brainpoolP(?:160|192))/i;

export function problemsOf(item: CertItem, now: Date): RawFinding[] {
  const { key, certificate, file, line } = item;
  const findings: RawFinding[] = [];
  const add = (ruleId: string, subject: string, severity?: Severity, text?: RawFinding['text']): void => void findings.push({ ruleId, file, line, subject: `${labelOf(item)}: ${subject}`, ...(severity ? { severity } : {}), ...(text ? { text } : {}) });

  if (key?.algorithm === 'RSA' && key.parameter && Number(key.parameter) < 2048) add('cert/weak-key', `${key.parameter} bits, and 2048 is the least`);
  else if (key?.algorithm === 'DSA') add('cert/weak-key', 'NIST withdrew DSA in 2023, and OpenSSH refuses it', 'HIGH');
  else if (key?.parameter && SHORT_CURVE.test(key.parameter)) add('cert/weak-key', `the curve ${key.parameter} is too small`);

  if (key && ALGORITHMS[key.algorithm].status === 'vulnerable') {
    const { severity, when } = quantumSeverity(item);
    const isExchange = key.algorithm === 'XDH' || key.algorithm === 'ECDH' || key.algorithm === 'DH';
    add('cert/quantum-vulnerable', when, severity, isExchange ? { replacement: 'ML-KEM-768 (FIPS 203), hybrid with X25519' } : undefined);
  }
  if (certificate) {
    const { signature, selfSigned, notAfter } = certificate;
    // Nobody checks the signature that a root makes over itself. It is trusted because it is on a list.
    if (signature.hash && BROKEN_HASHES.has(signature.hash)) add('cert/broken-signature', `signed with ${signature.name}${selfSigned ? '. It is self-signed, so programs that trust it do not check this' : ''}`, selfSigned ? 'LOW' : undefined);
    const left = daysLeft(notAfter, now);
    if (notAfter.getTime() <= now.getTime()) add('cert/expired', `ended on ${day(notAfter)}`);
    else if (left <= EXPIRING_DAYS) add('cert/expiring', `ends on ${day(notAfter)}, ${left === 0 ? 'today' : left === 1 ? 'in 1 day' : `in ${left} days`}`);
  }
  return findings;
}

/** Reads the certificates and keys of a folder, an archive or one file. Nothing is sent anywhere, and no server is asked. */
export async function auditCerts(target: string, { now = new Date(), onProgress }: { now?: Date; onProgress?: (files: number, file: string) => void } = {}): Promise<CertRun> {
  const started = performance.now();
  const { config, files, stats } = await loadTarget(target, { allowFile: true, binary: true, accept: (name) => CERT_FILE.test(name) });
  const run: CertRun = {
    target: path.basename(path.resolve(target)),
    scannedAt: now.toISOString(),
    durationMs: 0,
    items: [],
    findings: [],
    files: 0,
    unreadable: [],
    suppressed: 0,
    skippedLarge: 0,
    excluded: 0,
    disabledRules: [...config.disabledRules].filter((rule) => rule.startsWith('cert/')).sort(),
    ...(config.failOn ? { failOn: config.failOn } : {}),
  };
  let count = 0;
  for await (const { path: name, content, data } of files) {
    const file = { path: stripControl(name), content };
    onProgress?.(++count, file.path);
    const { items, unreadable } = readCertFile(file.path, content, data ?? Buffer.from(content));
    if (items.length > 0) run.files++;
    if (unreadable > 0 || items.length === 0) run.unreadable.push(file.path);
    for (const item of items) run.items.push(item);
    const found = items.flatMap((item) => problemsOf(item, now));
    // Private keys can stand in the same file, so everything the secret rules know is masked.
    const { findings, suppressed } = finish(file, found, scanSecrets(file, fileKind(file.path, content)).redactions, config.disabledRules);
    for (const finding of findings) run.findings.push(finding);
    run.suppressed += suppressed;
  }
  run.findings.sort(compareFindings);
  run.skippedLarge = stats.skippedLarge;
  run.excluded = stats.excluded;
  run.durationMs = Math.round(performance.now() - started);
  return run;
}
