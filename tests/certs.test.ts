import { X509Certificate, getCurves } from 'node:crypto';
import { promises as fs } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { stripVTControlCharacters } from 'node:util';
import { Validation } from '@cyclonedx/cyclonedx-library';
import AdmZip from 'adm-zip';
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { auditCerts, type CertRun, problemsOf } from '../src/certs/audit.js';
import { keyTypeOf, signatureInfo } from '../src/certs/algorithms.js';
import { algorithmOf, childrenOf, objectId, readDer } from '../src/certs/der.js';
import { readCertFile } from '../src/certs/read.js';
import { readSshLine } from '../src/certs/ssh.js';
import { runCerts } from '../src/commands/certs.js';
import { buildCertCbom } from '../src/reporters/cert-cbom.js';
import { renderCerts } from '../src/reporters/certs.js';
import { type CertOptions, ecPair, edPair, type KeyPair, makeCertificate, objectIdentifier, rsaPair, sequence, sshBlob, sshLine, sshPrivateKey, tagged, toPem } from './cert-factory.js';

const NOW = new Date('2026-12-30T12:00:00Z');
const later = (days: number): Date => new Date(NOW.getTime() + days * 86_400_000);

let keys: { rsa: KeyPair; short: KeyPair; ec: KeyPair; ed: KeyPair };
beforeAll(() => {
  keys = { rsa: rsaPair(2048), short: rsaPair(1024), ec: ecPair(), ed: edPair() };
});

const read = (content: string | Buffer, name = 'a.pem'): ReturnType<typeof readCertFile> => {
  const data = Buffer.from(content as string);
  return readCertFile(name, typeof content === 'string' ? content : data.includes(0) ? '' : data.toString(), data);
};
/** `rule severity` for one certificate. */
const problems = (options: CertOptions): string[] => read(toPem(makeCertificate(options))).items.flatMap((item) => problemsOf(item, NOW)).map(({ ruleId, severity }) => `${ruleId.slice(5)}${severity ? ` ${severity}` : ''}`);

describe('certificates', () => {
  it('are real, and show what Node.js shows', () => {
    const data = makeCertificate({ keys: keys.rsa, subject: 'shop.example', issuer: 'Shop CA' });
    const cert = new X509Certificate(data);
    expect(cert.verify(keys.rsa.publicKey)).toBe(true);
    const [item] = read(toPem(data)).items;
    expect(item).toMatchObject({ kind: 'certificate', format: 'PEM', line: 1, key: { name: 'RSA-2048' }, certificate: { name: 'shop.example', subject: 'CN=shop.example', issuer: 'CN=Shop CA', serial: '1234', selfSigned: false, signature: { name: 'sha256WithRSAEncryption', hash: 'SHA-256' }, notAfter: new Date('2029-01-01T00:00:00Z') } });
    expect(item?.fingerprint?.toUpperCase()).toBe(cert.fingerprint256.replaceAll(':', ''));
  });

  it('are read from PEM, from DER and from bundles', () => {
    const [a, b] = [makeCertificate({ keys: keys.rsa, subject: 'a' }), makeCertificate({ keys: keys.ec, subject: 'b' })];
    expect(read(a, 'a.cer').items).toMatchObject([{ kind: 'certificate', format: 'DER', key: { name: 'RSA-2048' } }]);
    const bundle = read(`# our servers\n${toPem(a)}\nnote\n${toPem(b, 'X509 CERTIFICATE')}${toPem(a, 'TRUSTED CERTIFICATE')}`);
    expect(bundle.items.map(({ certificate, line }) => `${certificate?.name}@${line}`)).toEqual(['a@2', `b@${toPem(a).split('\n').length + 3}`, expect.stringMatching(/^a@/)]);
    expect(bundle.unreadable).toBe(0);
  });

  it('count what cannot be read', () => {
    expect(read(toPem(Buffer.from('nonsense')))).toEqual({ items: [], unreadable: 1 });
    expect(read(Buffer.from([0x30, 0x82, 0xff, 0xff, 0, 0]), 'a.der')).toEqual({ items: [], unreadable: 1 });
    expect(read('just a note\n')).toEqual({ items: [], unreadable: 0 });
    expect(read('-----BEGIN CERTIFICATE-----\nAAAA')).toEqual({ items: [], unreadable: 0 });
  });
});

describe('problems', () => {
  it('finds keys that are too short', () => {
    expect(problems({ keys: keys.short })).toContain('weak-key');
    expect(problems({ keys: keys.rsa })).not.toContain('weak-key');
  });

  // Some builds of Node.js leave out old curves.
  it.runIf(getCurves().includes('secp192k1'))('finds curves that are too short', () => {
    expect(read(ecPair('secp192k1').publicKey.export({ type: 'spki', format: 'pem' }) as string).items.flatMap((item) => problemsOf(item, NOW)).map(({ ruleId }) => ruleId)).toContain('cert/weak-key');
  });

  it('finds signatures with MD5 and SHA-1, and rates a self-signed root as low', () => {
    expect(problems({ keys: keys.rsa, issuer: 'CA', hash: 'sha1' })).toContain('broken-signature');
    expect(problems({ keys: keys.rsa, issuer: 'CA', hash: 'md5' })).toContain('broken-signature');
    expect(problems({ keys: keys.ec, issuer: 'CA', hash: 'sha1' })).toContain('broken-signature');
    expect(problems({ keys: keys.rsa, hash: 'sha1' })).toContain('broken-signature LOW');
    for (const hash of ['sha256', 'sha384'] as const) expect(problems({ keys: keys.rsa, issuer: 'CA', hash }).join()).not.toContain('broken-signature');
  });

  it.each([
    [-400, 'expired'],
    [0, 'expired'],
    [1, 'expiring'],
    [29.9, 'expiring'],
    [31.1, undefined],
  ])('rates a certificate that ends in %s days', (days, expected) => {
    const found = problems({ keys: keys.ec, notAfter: later(days) }).filter((rule) => rule.startsWith('expir'));
    expect(found).toEqual(expected ? [expected] : []);
  });

  it('rates quantum-vulnerable keys by how long they have to last', () => {
    expect(problems({ keys: keys.ed, notAfter: new Date('2030-12-31T23:59:59Z') })).toEqual(['quantum-vulnerable LOW']);
    expect(problems({ keys: keys.ed, notAfter: new Date('2031-01-01T00:00:00Z') })).toEqual(['quantum-vulnerable MEDIUM']);
    expect(problems({ keys: keys.ec, notAfter: new Date('2036-01-01T00:00:00Z') })).toEqual(['quantum-vulnerable HIGH']);
    expect(read(sshLine(keys.ed), 'id.pub').items.flatMap((item) => problemsOf(item, NOW))).toMatchObject([{ ruleId: 'cert/quantum-vulnerable', severity: 'MEDIUM', subject: 'Ed25519 public key: without an end date' }]);
  });
});

describe('keys', () => {
  const pem = (key: KeyPair, options: object = {}): string => key.privateKey.export({ type: 'pkcs8', format: 'pem', ...options }) as string;

  it('reads public and private keys in every usual form', () => {
    expect(read(keys.rsa.publicKey.export({ type: 'spki', format: 'pem' }) as string).items).toMatchObject([{ kind: 'public-key', key: { name: 'RSA-2048' } }]);
    expect(read(keys.rsa.publicKey.export({ type: 'pkcs1', format: 'pem' }) as string).items).toMatchObject([{ kind: 'public-key', key: { name: 'RSA-2048' } }]);
    expect(read(pem(keys.ed)).items).toMatchObject([{ kind: 'private-key', encrypted: false, key: { name: 'Ed25519' } }]);
    expect(read(keys.ec.privateKey.export({ type: 'sec1', format: 'pem' }) as string).items).toMatchObject([{ kind: 'private-key', key: { name: 'EC key P-256' } }]);
    expect(read(keys.rsa.privateKey.export({ type: 'pkcs1', format: 'der' }), 'a.key').items).toMatchObject([{ kind: 'private-key', format: 'DER', key: { name: 'RSA-2048' } }]);
    expect(read(keys.ec.publicKey.export({ type: 'spki', format: 'der' }), 'a.der').items).toMatchObject([{ kind: 'public-key', format: 'DER' }]);
  });

  it('sees that a key has a password, and what it still says about itself', () => {
    const [modern] = read(pem(keys.rsa, { cipher: 'aes-256-cbc', passphrase: 'x' })).items;
    expect(modern).toMatchObject({ kind: 'private-key', encrypted: true });
    expect(modern?.key).toBeUndefined();
    expect(read(keys.rsa.privateKey.export({ type: 'pkcs1', format: 'pem', cipher: 'aes-128-cbc', passphrase: 'x' }) as string).items).toMatchObject([{ encrypted: true, key: { name: 'RSA' } }]);
  });

  it('gives a private key the fingerprint of its public half', () => {
    const [open] = read(pem(keys.ec)).items;
    const [half] = read(keys.ec.publicKey.export({ type: 'spki', format: 'pem' }) as string).items;
    expect(open?.fingerprint).toBe(half?.fingerprint);
  });

  it('names post-quantum keys, also when this Node.js cannot open them', () => {
    const wrap = (id: string): string => toPem(sequence(sequence(objectIdentifier(id)), Buffer.from([0x03, 0x03, 0, 1, 2])), 'PUBLIC KEY');
    expect(read(wrap('2.16.840.1.101.3.4.3.18')).items).toMatchObject([{ key: { name: 'ML-DSA-65' } }]);
    expect(read(wrap('2.16.840.1.101.3.4.4.2')).items).toMatchObject([{ key: { name: 'ML-KEM-768' } }]);
    expect(read(wrap('2.16.840.1.101.3.4.3.22')).items).toMatchObject([{ key: { algorithm: 'SLH-DSA' } }]);
    expect(read(wrap('2.16.840.1.101.3.4.3.18')).items.flatMap((item) => problemsOf(item, NOW))).toEqual([]);
    expect(read(wrap('1.2.3.4'))).toEqual({ items: [], unreadable: 1 });
  });
});

describe('OpenSSH keys', () => {
  it('reads every type, with its size', () => {
    expect(readSshLine(sshLine(keys.rsa))).toEqual({ key: { algorithm: 'RSA', name: 'RSA-2048', parameter: '2048' }, comment: 'jane@laptop' });
    expect(readSshLine(sshLine(keys.short))?.key.name).toBe('RSA-1024');
    expect(readSshLine(sshLine(keys.ec))?.key.name).toBe('ECDSA P-256');
    expect(readSshLine(sshLine(ecPair('secp521r1')))?.key.name).toBe('ECDSA P-521');
    expect(readSshLine(`from="10.0.0.0/8" ${sshLine(keys.ed)}`)?.key.name).toBe('Ed25519');
  });

  it('reads the file of a public key, and the format of RFC 4716', () => {
    expect(read(sshLine(keys.ed), 'id.pub').items).toMatchObject([{ kind: 'public-key', format: 'OpenSSH', line: 1, key: { name: 'Ed25519' } }]);
    const body = sshBlob(keys.rsa).blob.toString('base64').replace(/.{1,70}/g, '$&\n');
    expect(read(`---- BEGIN SSH2 PUBLIC KEY ----\nComment: "jane"\n${body}---- END SSH2 PUBLIC KEY ----\n`, 'id.pub').items).toMatchObject([{ key: { name: 'RSA-2048' } }]);
  });

  it('reads the public half of a private key, with and without a password', () => {
    expect(read(sshPrivateKey(keys.ed)).items).toMatchObject([{ kind: 'private-key', format: 'OpenSSH', encrypted: false, key: { name: 'Ed25519' } }]);
    expect(read(sshPrivateKey(keys.rsa, 'aes256-ctr')).items).toMatchObject([{ encrypted: true, key: { name: 'RSA-2048' } }]);
  });

  it('refuses broken ones', () => {
    for (const line of ['ssh-rsa AAAAB3NzaC1yc2EAAAADAQAB', `ssh-ed25519 ${'A'.repeat(68)}`, 'ssh-rsa not base64 at all here', '']) expect(readSshLine(line), line).toBeUndefined();
    expect(read('ssh-rsa AAAAB3NzaC1yc2EAAAADAQAB jane\n', 'id.pub')).toEqual({ items: [], unreadable: 1 });
  });
});

describe('DER', () => {
  it('reads elements, and stops at everything that is not one', () => {
    expect(objectId(readDer(objectIdentifier('1.2.840.113549.1.1.11')))).toBe('1.2.840.113549.1.1.11');
    expect(objectId(readDer(objectIdentifier('2.16.840.1.101.3.4.3.18')))).toBe('2.16.840.1.101.3.4.3.18');
    expect(childrenOf(readDer(sequence(objectIdentifier('1.2.3'), objectIdentifier('1.2.4'))))).toHaveLength(2);
    for (const bytes of [[], [0x30], [0x30, 0x80], [0x30, 0x85, 1, 1, 1, 1, 1], [0x30, 0x05, 1], [0x3f, 0x01, 0]]) expect(readDer(Buffer.from(bytes))).toBeUndefined();
    expect(childrenOf(readDer(Buffer.from([0x30, 0x02, 0x04, 0x05])))).toEqual([]);
    expect(algorithmOf(readDer(sequence()))).toBeUndefined();
  });

  it('knows the hash of RSA-PSS, which is SHA-1 when nothing is said', () => {
    const pss = (parameters: Buffer): ReturnType<typeof signatureInfo> => signatureInfo(algorithmOf(readDer(sequence(objectIdentifier('1.2.840.113549.1.1.10'), parameters))));
    expect(pss(sequence())).toEqual({ name: 'rsassaPss', hash: 'SHA-1' });
    expect(pss(sequence(tagged(0, sequence(objectIdentifier('2.16.840.1.101.3.4.2.1')))))).toEqual({ name: 'rsassaPss', hash: 'SHA-256' });
    expect(signatureInfo(undefined)).toEqual({ name: 'unknown' });
    expect(signatureInfo({ id: '2.16.840.1.101.3.4.3.18', parameters: undefined })).toEqual({ name: 'ML-DSA-65' });
    expect(keyTypeOf(undefined)).toBeUndefined();
  });
});

describe('qrypsol certs', () => {
  let root: string;
  let output: string[];
  beforeEach(async () => {
    root = await fs.mkdtemp(path.join(os.tmpdir(), 'qrypsol-certs-'));
    output = [];
    vi.spyOn(console, 'log').mockImplementation((...args) => void output.push(args.join(' ')));
  });
  afterEach(async () => {
    vi.restoreAllMocks();
    await fs.rm(root, { recursive: true, force: true });
  });
  const write = async (files: Record<string, string | Buffer>): Promise<void> => {
    for (const [name, content] of Object.entries(files)) {
      await fs.mkdir(path.dirname(path.join(root, name)), { recursive: true });
      await fs.writeFile(path.join(root, name), content);
    }
  };
  const all = (): Record<string, string | Buffer> => ({
    'web/server.crt': toPem(makeCertificate({ keys: keys.rsa, subject: 'shop.example', issuer: 'CA', notAfter: later(10) })),
    'web/server.cer': makeCertificate({ keys: keys.ec, subject: 'ec.example', notAfter: new Date('2040-01-01T00:00:00Z') }),
    'web/server.key': keys.rsa.privateKey.export({ type: 'pkcs8', format: 'pem' }) as string,
    'ssh/id.pub': sshLine(keys.ed),
    'ssh/id.key': sshPrivateKey(keys.ed, 'aes256-ctr'),
    'notes.key': 'just a note\n',
    'node_modules/x/test.pem': toPem(makeCertificate({ keys: keys.short })),
    '.git/x.pem': toPem(makeCertificate({ keys: keys.short })),
    'readme.md': toPem(makeCertificate({ keys: keys.short })),
  });

  it('walks a folder, and leaves out packages, Git and other files', async () => {
    await write(all());
    const run = await auditCerts(root, { now: NOW });
    expect(run.items.map(({ file, kind }) => `${file} ${kind}`).sort()).toEqual(['ssh/id.key private-key', 'ssh/id.pub public-key', 'web/server.cer certificate', 'web/server.crt certificate', 'web/server.key private-key']);
    expect(run.unreadable).toEqual(['notes.key']);
    expect(run.findings.map(({ ruleId, file, severity }) => `${ruleId} ${file} ${severity}`)).toContain('cert/expiring web/server.crt MEDIUM');
    expect(run.findings.map(({ ruleId, file, severity }) => `${ruleId} ${file} ${severity}`)).toContain('cert/quantum-vulnerable web/server.cer HIGH');
  });

  it('reads an archive and a single file', async () => {
    const zip = new AdmZip();
    zip.addFile('certs/a.cer', makeCertificate({ keys: keys.ec, subject: 'zip.example' }));
    zip.writeZip(path.join(root, 'certs.zip'));
    expect((await auditCerts(path.join(root, 'certs.zip'))).items).toMatchObject([{ certificate: { name: 'zip.example' } }]);
    await write({ 'one.crt': toPem(makeCertificate({ keys: keys.ec, subject: 'one.example' })) });
    expect((await auditCerts(path.join(root, 'one.crt'))).items).toMatchObject([{ certificate: { name: 'one.example' } }]);
  });

  it('writes a CBOM that is valid CycloneDX 1.6, without any private key', async () => {
    await write(all());
    const run = await auditCerts(root, { now: NOW });
    const cbom = buildCertCbom(run) as { components: { name: string; 'bom-ref': string; cryptoProperties: { assetType: string; certificateProperties?: Record<string, string> } }[] };
    const validator = new Validation.JsonStrictValidator('1.6' as ConstructorParameters<typeof Validation.JsonStrictValidator>[0]);
    expect(await validator.validate(JSON.stringify(cbom))).toBeNull();
    const refs = new Set(cbom.components.map((component) => component['bom-ref']));
    expect(refs.size).toBe(cbom.components.length);
    const certificate = cbom.components.find(({ name }) => name === 'shop.example');
    expect(certificate?.cryptoProperties).toMatchObject({ assetType: 'certificate', certificateProperties: { subjectName: 'CN=shop.example', issuerName: 'CN=CA', notValidAfter: later(10).toISOString(), certificateFormat: 'X.509' } });
    // Everything that a certificate names is in the list.
    expect(refs).toContain(certificate?.cryptoProperties.certificateProperties?.['signatureAlgorithmRef']);
    expect(refs).toContain(certificate?.cryptoProperties.certificateProperties?.['subjectPublicKeyRef']);
    expect(new Set(cbom.components.map(({ cryptoProperties }) => cryptoProperties.assetType))).toEqual(new Set(['algorithm', 'certificate', 'related-crypto-material']));
    expect(JSON.stringify(cbom)).not.toContain('jane');
  });

  const everything = (run: CertRun): string => JSON.stringify(run) + renderCerts(run, undefined, 100) + JSON.stringify(buildCertCbom(run));

  it('never shows a private key', async () => {
    await write(all());
    const body = (keys.rsa.privateKey.export({ type: 'pkcs8', format: 'der' }) as Buffer).toString('base64');
    const text = everything(await auditCerts(root, { now: NOW }));
    for (let at = 0; at + 24 <= body.length; at += 64) expect(text).not.toContain(body.slice(at, at + 24));
  });

  it('prints an inventory, writes the CBOM and sets the exit code', async () => {
    await write({ 'old.crt': toPem(makeCertificate({ keys: keys.short, subject: 'old.example', issuer: 'CA', hash: 'sha1', notAfter: new Date('2024-01-01T00:00:00Z') })) });
    expect(await runCerts(root, { output: path.join(root, 'out'), cbom: true, failOn: 'CRITICAL' })).toBe(true);
    const text = stripVTControlCharacters(output.join('\n'));
    for (const part of ['Key that is too short for today', 'Certificate signed with a broken hash', 'Certificate has expired', 'RSA-1024 certificate of old.example', 'ended 2024-01-01', 'sha1WithRSAEncryption', 'end of 2030', 'qrypsol-certs-cbom.json']) expect(text).toContain(part);
    expect(JSON.parse(await fs.readFile(path.join(root, 'out/qrypsol-certs-cbom.json'), 'utf8'))).toMatchObject({ specVersion: '1.6' });
    expect(await runCerts(root, { output: root })).toBe(false);
  });

  it('follows the settings of the project, and says when there is nothing', async () => {
    await write({ 'a.crt': toPem(makeCertificate({ keys: keys.short })), 'old/b.crt': toPem(makeCertificate({ keys: keys.short })), '.qrypsolrc.json': '{"exclude":["old/"],"disabledRuleIds":["cert/weak-key"]}' });
    const run = await auditCerts(root, { now: NOW });
    expect(run.items).toHaveLength(1);
    expect(run.findings.map(({ ruleId }) => ruleId)).toEqual(['cert/quantum-vulnerable']);
    expect(stripVTControlCharacters(renderCerts(run, undefined, 100))).toMatch(/1 file or folder was excluded[\s\S]*Turned off in \.qrypsolrc\.json: cert\/weak-key/);
    await fs.mkdir(path.join(root, 'empty'));
    expect(stripVTControlCharacters(renderCerts(await auditCerts(path.join(root, 'empty')), undefined, 80))).toMatch(/^Nothing to check in empty\./);
  });

  it('stays quick on files that are made to be slow', () => {
    for (const content of ['-----BEGIN CERTIFICATE-----'.repeat(40_000), '-'.repeat(1_000_000), 'ssh-rsa '.repeat(120_000), `ssh-rsa ${'A'.repeat(1_000_000)}`, '---- BEGIN SSH2 PUBLIC KEY ----'.repeat(30_000)]) {
      const started = performance.now();
      read(content, 'x.pub');
      expect(performance.now() - started, content.slice(0, 30)).toBeLessThan(2000);
    }
  });
});
