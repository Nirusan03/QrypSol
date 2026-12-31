import { createHash, createPublicKey, generateKeyPairSync, verify } from 'node:crypto';
import { promises as fs } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { stripVTControlCharacters } from 'node:util';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { type Attestation, serialize, signedBytes, signStatement, verifyAttestation } from '../src/attest/attestation.js';
import { attest, scanCommit, scanRules } from '../src/attest/create.js';
import { keyId, newKey, readPrivateKey, readPublicKey, type SigningKey } from '../src/attest/keys.js';
import { runAttest } from '../src/commands/attest.js';
import { runVerify } from '../src/commands/verify.js';
import { scan } from '../src/engine/index.js';
import { fake, FIXTURE, TestRepo } from './helpers.js';

const STRIPE = fake('sk_', 'live_', 'a8Kd72mVx91LpQz40TnB');
const MD5 = "import { createHash } from 'node:crypto';\nexport const id = (s) => createHash('md5').update(s).digest('hex');\n";
/** Older versions of Node.js have no ML-DSA. The tests for it run where it exists, as in CI. */
const hasMlDsa = ((): boolean => {
  try {
    return Boolean(newKey('ml-dsa-65'));
  } catch {
    return false;
  }
})();

let repo: TestRepo;
let out: string;
let output: string[];
beforeEach(async () => {
  repo = new TestRepo();
  out = await fs.mkdtemp(path.join(os.tmpdir(), 'qrypsol-attest-'));
  output = [];
  vi.spyOn(console, 'log').mockImplementation((...args) => void output.push(args.join(' ')));
});
afterEach(async () => {
  vi.restoreAllMocks();
  repo.remove();
  await fs.rm(out, { recursive: true, force: true });
});
const text = (): string => stripVTControlCharacters(output.join('\n'));
const signed = async (key: SigningKey = newKey('ed25519')): Promise<{ attestation: Attestation; cbom: string; key: SigningKey }> => ({ ...attest(await scanCommit(repo.dir), key), key });

describe('what is signed', () => {
  it('names the commit, the grades, the rules and the CBOM', async () => {
    repo.commit({ 'a.js': MD5, 'b.js': '1;\n' });
    const { attestation, cbom, key } = await signed();
    const { statement, signature } = attestation;
    expect(statement).toMatchObject({
      _type: 'https://in-toto.io/Statement/v1',
      subject: [{ digest: { gitCommit: repo.git('rev-parse', 'HEAD').trim() } }],
      predicate: { grades: { security: { grade: 'A+', score: 100 }, quantum: { grade: 'C+' } }, findings: { critical: 0, high: 1, medium: 0, low: 0 }, filesScanned: 2, rules: { active: scanRules().length, disabled: [], packs: [] }, hidden: { suppressed: 0, excluded: 0 } },
    });
    expect(statement.predicate.cbom.sha256).toBe(createHash('sha256').update(cbom).digest('hex'));
    expect(JSON.parse(cbom)).toMatchObject({ specVersion: '1.6' });
    expect(signature).toMatchObject({ algorithm: 'Ed25519', keyId: keyId(key.publicKey) });
  });

  it('is about the commit, and not about the files on the disk', async () => {
    repo.commit({ 'a.js': MD5 });
    repo.write({ 'a.js': '1;\n', 'secret.js': `const key = '${STRIPE}';\n` });
    const { result, commit } = await scanCommit(repo.dir);
    expect(result.findings.map(({ ruleId }) => ruleId)).toEqual(['pqc/md5']);
    repo.commit({ 'a.js': '1;\n' });
    expect((await scanCommit(repo.dir)).result.findings.map(({ ruleId }) => ruleId)).toEqual(['secret/stripe-live-key']);
    expect((await scanCommit(repo.dir, { commit })).result.findings.map(({ ruleId }) => ruleId)).toEqual(['pqc/md5']);
  });

  it('finds in a commit what a scan finds in the folder', async () => {
    await fs.cp(FIXTURE, path.join(repo.dir, 'app'), { recursive: true });
    repo.commit({ 'app/.qrypsolignore': 'legacy/\n', 'app/.qrypsolrc.json': '{"disabledRuleIds":["pqc/md5"]}' });
    const folder = await scan(path.join(repo.dir, 'app'));
    const { result, within } = await scanCommit(path.join(repo.dir, 'app'));
    expect(within).toBe('app');
    expect(result.findings).toEqual(folder.findings);
    expect(result.scores).toEqual(folder.scores);
    // The order of the files differs, and does not matter.
    const sorted = (assets: typeof folder.assets): string[] => assets.map((asset) => JSON.stringify(asset)).sort();
    expect(sorted(result.assets)).toEqual(sorted(folder.assets));
    expect(result.coverage).toEqual(folder.coverage);
  });

  it('says what the settings of the project kept out', async () => {
    repo.commit({ 'a.js': `// qrypsol-ignore pqc/md5 a cache key\n${MD5.split('\n')[1]}\n`.replace('createHash', "require('crypto').createHash"), 'old/b.js': MD5, '.qrypsolrc.json': '{"exclude":["old/"],"disabledRuleIds":["pqc/sha1"]}' });
    const { attestation } = await signed();
    expect(attestation.statement.predicate).toMatchObject({ hidden: { suppressed: 1, excluded: 1 }, rules: { disabled: ['pqc/sha1'], active: scanRules().length - 1 } });
  });

  it('holds no code, no file names and no secrets', async () => {
    repo.commit({ 'very-private-name.js': `const key = '${STRIPE}';\n${MD5}` });
    const { attestation } = await signed();
    const file = serialize(attestation);
    for (const part of [STRIPE, STRIPE.slice(8), 'very-private-name', 'createHash', 'md5']) expect(file).not.toContain(part);
  });

  it('explains what it needs', async () => {
    await expect(scanCommit(repo.dir)).rejects.toThrow(/no commits yet/);
    await expect(scanCommit(out)).rejects.toThrow(/not inside a Git repository/);
    repo.commit({ 'a.js': '1;\n' });
    for (const commit of ['nope', '--output=x']) await expect(scanCommit(repo.dir, { commit })).rejects.toThrow(/There is no commit called/);
  });
});

describe('checking', () => {
  it('accepts what was signed, also with the line breaks of Windows', async () => {
    repo.commit({ 'a.js': MD5 });
    const { attestation, key } = await signed();
    expect(verifyAttestation(serialize(attestation), key.publicKey)).toEqual({ valid: true, attestation });
    expect(verifyAttestation(serialize(attestation).replaceAll('\n', '\r\n'), key.publicKey).valid).toBe(true);
  });

  it('refuses a file in which any single character was changed, added or taken away', async () => {
    repo.commit({ 'a.js': MD5 });
    const { attestation, key } = await signed();
    const file = serialize(attestation);
    const accepted: number[] = [];
    for (let at = 0; at < file.length; at++) {
      const other = file[at] === '7' ? '8' : '7';
      const versions = [`${file.slice(0, at)}${other}${file.slice(at + 1)}`, file.slice(0, at) + file.slice(at + 1), `${file.slice(0, at)} ${file.slice(at)}`];
      if (versions.some((version) => verifyAttestation(version, key.publicKey).valid)) accepted.push(at);
    }
    expect(file.length).toBeGreaterThan(1000);
    expect(accepted).toEqual([]);
  });

  it('refuses another key, a borrowed signature and a file that is something else', async () => {
    repo.commit({ 'a.js': MD5 });
    const { attestation, key } = await signed();
    const reason = (content: string, publicKey = key.publicKey): string => {
      const verdict = verifyAttestation(content, publicKey);
      return verdict.valid ? 'valid' : verdict.reason;
    };
    const other = newKey('ed25519');
    expect(reason(serialize(attestation), other.publicKey)).toMatch(/signed with another key/);
    // The name of the key is replaced as well, so only the signature itself can tell.
    expect(reason(serialize({ ...attestation, signature: { ...attestation.signature, keyId: keyId(other.publicKey) } }), other.publicKey)).toMatch(/does not fit the content/);
    const better = structuredClone(attestation);
    better.statement.predicate.grades.quantum = { grade: 'A+', score: 100 };
    expect(reason(serialize(better))).toMatch(/changed after it was signed/);
    expect(reason(serialize({ ...attestation, signature: { ...attestation.signature, algorithm: 'ML-DSA-65' } }))).toMatch(/this is a key for Ed25519/);
    expect(reason(serialize({ ...attestation, signature: { ...attestation.signature, value: '' } }))).toMatch(/does not fit/);
    expect(reason(JSON.stringify(attestation))).toMatch(/file around it was edited/);
    expect(reason(JSON.stringify({ ...attestation, note: 'x' }))).toMatch(/not a QrypSol attestation/);
    for (const content of ['', '{', 'null', '[]', '{"statement":1}']) expect(reason(content)).toMatch(/not valid JSON|not a QrypSol attestation/);
  });

  it('refuses a statement that is signed but makes no sense', () => {
    const key = newKey('ed25519');
    const verdict = verifyAttestation(serialize(signStatement({ hello: 'world' } as never, key)), key.publicKey);
    expect(verdict).toEqual({ valid: false, reason: expect.stringContaining('not a QrypSol result') });
  });

  it('signs in the way of DSSE, so other supply-chain tools can check it', async () => {
    repo.commit({ 'a.js': MD5 });
    const { attestation, key } = await signed();
    const payload = Buffer.from(JSON.stringify(attestation.statement));
    const type = 'application/vnd.in-toto+json';
    const encoded = Buffer.concat([Buffer.from(`DSSEv1 ${type.length} ${type} ${payload.length} `), payload]);
    expect(signedBytes(attestation.statement)).toEqual(encoded);
    expect(verify(null, encoded, key.publicKey, Buffer.from(attestation.signature.value, 'base64'))).toBe(true);
  });
});

describe('keys', () => {
  const pem = (key: SigningKey, options: object = {}): string => key.privateKey.export({ type: 'pkcs8', format: 'pem', ...options }) as string;

  it('reads PEM files, also with a password', () => {
    const key = newKey('ed25519');
    expect(keyId(readPrivateKey(pem(key), 'k').publicKey)).toBe(keyId(key.publicKey));
    const locked = pem(key, { cipher: 'aes-256-cbc', passphrase: 'open sesame' });
    expect(() => readPrivateKey(locked, 'k', undefined)).toThrow(/k has a password\. Set it in QRYPSOL_KEY_PASSPHRASE/);
    expect(() => readPrivateKey(locked, 'k', 'wrong')).toThrow(/does not fit/);
    expect(keyId(readPrivateKey(locked, 'k', 'open sesame').publicKey)).toBe(keyId(key.publicKey));
  });

  it('refuses other kinds of keys and other files', () => {
    const rsa = generateKeyPairSync('rsa', { modulusLength: 2048 });
    expect(() => readPrivateKey(rsa.privateKey.export({ type: 'pkcs8', format: 'pem' }) as string, 'k')).toThrow(/type rsa cannot sign/);
    expect(() => readPublicKey(rsa.publicKey.export({ type: 'spki', format: 'pem' }) as string, 'k')).toThrow(/type rsa cannot sign/);
    expect(() => readPrivateKey('hello', 'k')).toThrow(/not a private key in PEM format/);
    expect(() => readPublicKey('hello', 'k')).toThrow(/not a public key in PEM format/);
  });

  it.skipIf(hasMlDsa)('says what ML-DSA needs, where it is missing', () => {
    expect(() => newKey('ml-dsa-65')).toThrow(/ML-DSA-65 needs Node\.js 24\.7 or later/);
    // SEQUENCE { SEQUENCE { id-ml-dsa-65 }, BIT STRING } with an empty key of the right size.
    const der = Buffer.concat([Buffer.from('308207b2300b0609608648016503040312038207a100', 'hex'), Buffer.alloc(1952)]);
    const key = `-----BEGIN PUBLIC KEY-----\n${der.toString('base64').replace(/.{64}/g, '$&\n')}\n-----END PUBLIC KEY-----\n`;
    expect(() => readPublicKey(key, 'signer.pem')).toThrow(/signer\.pem is a key for ML-DSA-65, which needs Node\.js 24\.7 or later/);
  });

  it.runIf(hasMlDsa)('signs with ML-DSA-65', async () => {
    repo.commit({ 'a.js': MD5 });
    const { attestation, key } = await signed(newKey('ml-dsa-65'));
    expect(attestation.signature.algorithm).toBe('ML-DSA-65');
    // FIPS 204: 3309 bytes.
    expect(Buffer.from(attestation.signature.value, 'base64')).toHaveLength(3309);
    const file = serialize(attestation);
    expect(verifyAttestation(file, key.publicKey).valid).toBe(true);
    for (let at = 0; at < file.length; at += 97) expect(verifyAttestation(`${file.slice(0, at)}${file[at] === '7' ? '8' : '7'}${file.slice(at + 1)}`, key.publicKey).valid, String(at)).toBe(false);
  });
});

describe('qrypsol attest and verify', () => {
  const at = (name: string): string => path.join(out, name);
  const files = { attestation: 'qrypsol-attestation.json', key: 'qrypsol-attestation.pub.pem', cbom: 'qrypsol-cbom.json' };

  it('writes three files that belong together, and keeps no private key', async () => {
    repo.commit({ 'a.js': MD5 });
    expect(await runAttest(repo.dir, { algorithm: 'ed25519', output: out })).toBe(false);
    expect((await fs.readdir(out)).sort()).toEqual(Object.values(files).sort());
    for (const name of Object.values(files)) expect(await fs.readFile(at(name), 'utf8')).not.toContain('PRIVATE KEY');
    expect(text()).toContain('A new key was used once and not kept.');
    output.length = 0;
    expect(await runVerify(at(files.attestation), { key: at(files.key), cbom: at(files.cbom) })).toBe(true);
    expect(text().replace(/\s+/g, ' ')).toMatch(/✓ Valid.*Quantum readiness C\+.*is the CBOM that was signed/);
  });

  it('refuses a changed file and another CBOM', async () => {
    repo.commit({ 'a.js': MD5 });
    await runAttest(repo.dir, { algorithm: 'ed25519', output: out });
    const file = await fs.readFile(at(files.attestation), 'utf8');
    await fs.writeFile(at('changed.json'), file.replace('"high": 1', '"high": 0'));
    expect(await runVerify(at('changed.json'), { key: at(files.key) })).toBe(false);
    await fs.appendFile(at(files.cbom), ' ');
    expect(await runVerify(at(files.attestation), { key: at(files.key), cbom: at(files.cbom) })).toBe(false);
    expect(text()).toMatch(/✗ Not valid[\s\S]*is not the CBOM that was signed/);
    await expect(runVerify(at('none.json'), { key: at(files.key) })).rejects.toThrow(/There is no file at/);
  });

  it('makes a key once and signs with it again', async () => {
    repo.commit({ 'a.js': MD5 });
    const key = at('keys/team.pem');
    await runAttest(repo.dir, { algorithm: 'ed25519', output: out, generateKey: key });
    const first = await fs.readFile(at(files.key), 'utf8');
    if (process.platform !== 'win32') expect((await fs.stat(key)).mode & 0o777).toBe(0o600);
    await expect(runAttest(repo.dir, { algorithm: 'ed25519', output: out, generateKey: key })).rejects.toThrow(/already exists\. Use it with --key/);
    await runAttest(repo.dir, { algorithm: 'ed25519', output: out, key });
    expect(await fs.readFile(at(files.key), 'utf8')).toBe(first);
    expect(createPublicKey(first).asymmetricKeyType).toBe('ed25519');
    await expect(runAttest(repo.dir, { algorithm: 'ed25519', output: out, key, generateKey: key })).rejects.toThrow(/not both/);
    await expect(runAttest(repo.dir, { algorithm: 'ed25519', output: out, key: at('none.pem') })).rejects.toThrow(/Cannot read the key/);
  });

  it('warns about a private key that Git would take', async () => {
    repo.commit({ 'a.js': '1;\n', '.gitignore': 'ignored.pem\n' });
    await runAttest(repo.dir, { algorithm: 'ed25519', output: out, generateKey: path.join(repo.dir, 'open.pem') });
    expect(text().replace(/\s+/g, ' ')).toContain('Git does not ignore it');
    output.length = 0;
    await runAttest(repo.dir, { algorithm: 'ed25519', output: out, generateKey: path.join(repo.dir, 'ignored.pem') });
    expect(text().replace(/\s+/g, ' ')).not.toContain('Git does not ignore it');
  });

  // Windows has two names for one folder, such as RUNNER~1 and runneradmin. A link does the same on every system.
  it('warns about it under every name of the folder, and in every repository', async () => {
    repo.commit({ 'a.js': '1;\n', '.gitignore': 'ignored.pem\n' });
    const link = at('link');
    await fs.symlink(repo.dir, link, 'junction');
    const other = new TestRepo();
    const warns = async (generateKey: string): Promise<boolean> => {
      output.length = 0;
      await runAttest(repo.dir, { algorithm: 'ed25519', output: at('reports'), generateKey });
      const shown = text().replace(/\s+/g, ' ');
      expect(shown).toContain('is your private key');
      return shown.includes('Git does not ignore it');
    };
    try {
      expect(await warns(path.join(link, 'open.pem')), 'through a link').toBe(true);
      expect(await warns(path.join(link, 'ignored.pem')), 'ignored, through a link').toBe(false);
      expect(await warns(path.join(other.dir, 'open.pem')), 'in another repository').toBe(true);
      expect(await warns(at('open.pem')), 'in no repository').toBe(false);
    } finally {
      other.remove();
    }
  });

  it('signs nothing when the gate fails, and records the gate when it passes', async () => {
    repo.commit({ 'a.js': MD5 });
    expect(await runAttest(repo.dir, { algorithm: 'ed25519', output: out, failOn: 'HIGH' })).toBe(true);
    expect(await fs.readdir(out)).toEqual([]);
    expect(text()).toContain('Nothing was signed');
    expect(await runAttest(repo.dir, { algorithm: 'ed25519', output: out, failOn: 'CRITICAL' })).toBe(false);
    expect(JSON.parse(await fs.readFile(at(files.attestation), 'utf8'))).toMatchObject({ statement: { predicate: { gate: { failOn: 'critical', passed: true } } } });
  });

  it('records the rules from files with their hash', async () => {
    repo.commit({ 'a.js': MD5 });
    await runAttest(repo.dir, { algorithm: 'ed25519', output: out, rules: ['cnsa-2.0'] });
    const pack = await fs.readFile(new URL('../policies/cnsa-2.0.yml', import.meta.url), 'utf8');
    expect(JSON.parse(await fs.readFile(at(files.attestation), 'utf8'))).toMatchObject({ statement: { predicate: { rules: { packs: [{ name: 'CNSA 2.0', rules: 10, sha256: createHash('sha256').update(pack).digest('hex') }] } } } });
  });

  it('mentions changes that are not committed', async () => {
    repo.commit({ 'a.js': MD5 });
    repo.write({ 'a.js': '1;\n' });
    await runAttest(repo.dir, { algorithm: 'ed25519', output: out });
    expect(text().replace(/\s+/g, ' ')).toContain('You have changes that are not committed. They are not part of this result');
  });
});
