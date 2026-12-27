import { execFileSync, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { promises as fs } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { parse } from '@babel/parser';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { type FixCommandOptions, runFix } from '../src/commands/fix.js';
import { scan } from '../src/engine/index.js';
import { BACKUP_DIR, latestSnapshot, rollback } from '../src/fixer/snapshot.js';
import { CLI, fake, FIXTURE } from './helpers.js';

const SECRETS = ['Zk3vQ9xLm2Rt7Yb4', '9aB3cD7eF1gH5jK2', 'Q7R2T9W4X6Y1Z8B3', 'f4K9z1Qw8Xr3Tn6V', 'a8Kd02mZqL4xVt7R', '9f8e7d6c5b4a3928', 'QwxpsJ005CzJrCER', 'q7Rk2vXp9LmTz4Wc', 'Vb7nQ2xKd9'];
const IMPORT = "import { createHash } from 'node:crypto';\n";
const WEAK = `${IMPORT}export const id = (text) => createHash('md5').update(text).digest('hex');\n`;

let root: string;
let dir: string;
let output: string[];
beforeEach(async () => {
  root = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), 'qrypsol-fix-')));
  dir = path.join(root, 'app');
  await fs.mkdir(dir);
  output = [];
  vi.spyOn(console, 'log').mockImplementation((...args) => void output.push(args.join(' ')));
});
afterEach(async () => {
  vi.restoreAllMocks();
  await fs.rm(root, { recursive: true, force: true });
});

const text = (): string => output.join('\n').replace(/\u001b\[[\d;]*m/g, '');
const run = (options: FixCommandOptions = {}, target = dir): Promise<boolean> => ((output.length = 0), runFix(target, options));
async function write(files: Record<string, string | Buffer>): Promise<void> {
  for (const [name, content] of Object.entries(files)) {
    await fs.mkdir(path.join(dir, path.dirname(name)), { recursive: true });
    await fs.writeFile(path.join(dir, name), content);
  }
}
const read = (name: string): Promise<string> => fs.readFile(path.join(dir, name), 'utf8');
/** Hash of every file, and of its mode. The backup folder is left out. */
async function snapshotOf(folder = dir): Promise<Record<string, string>> {
  const files: Record<string, string> = {};
  for (const entry of await fs.readdir(folder, { recursive: true, withFileTypes: true })) {
    const file = path.join(entry.parentPath, entry.name);
    const name = path.relative(folder, file);
    if (!entry.isFile() || name.startsWith(BACKUP_DIR)) continue;
    files[name] = `${createHash('sha256').update(await fs.readFile(file)).digest('hex')} ${((await fs.stat(file)).mode & 0o777).toString(8)}`;
  }
  return files;
}
const useFixture = (): Promise<void> => fs.cp(FIXTURE, dir, { recursive: true });

describe('qrypsol fix (dry run)', () => {
  it('changes no file, and shows a diff for every fix', async () => {
    await useFixture();
    const before = await snapshotOf(root);
    await run();
    expect(await snapshotOf(root)).toEqual(before);
    expect(await fs.readdir(dir)).not.toContain(BACKUP_DIR);
    const shown = text();
    expect(shown).toContain('--- a/server.ts\n+++ b/server.ts');
    expect(shown).toMatch(/-export const etag = .*digest\('md5'\).*\n\+export const etag = .*digest\('sha256' \/\* qrypsol: was md5 \*\/\)/);
    expect(shown).toMatch(/-\s+ssl_protocols SSLv3 TLSv1\n-\s+TLSv1\.1 TLSv1\.2;\n\+\s+ssl_protocols TLSv1\.3;/);
    expect(shown).toMatch(/Dry run.*no file was changed/i);
    expect(shown).toContain('--apply');
    expect(shown).toContain('--include-review');
    await run({ dryRun: true });
    expect(await snapshotOf(root)).toEqual(before);
  });

  it('never shows a secret', async () => {
    await useFixture();
    await run();
    expect(text()).toContain('[REDACTED]');
    expect(text()).toMatch(/\+const OPENAI_API_KEY = process\.env\.OPENAI_API_KEY;/);
    for (const secret of SECRETS) expect(text()).not.toContain(secret);
    await run({ apply: true, includeReview: true });
    for (const secret of SECRETS) expect(text()).not.toContain(secret);
  });

  it('prints diffs that Git can apply, with the same result as --apply', async () => {
    await write({
      'src/a.js': `${'// line\n'.repeat(9)}${WEAK}${'// line\n'.repeat(9)}export const b = createHash('sha1');`,
      'nginx.conf': 'server {\n  listen 443 ssl;\n  ssl_protocols TLSv1 TLSv1.2;\n}\n',
      'my app.py': 'import ssl\nctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1)\n',
    });
    await run();
    const lines = text().split('\n');
    const diff = lines.slice(lines.findIndex((line) => line.startsWith('diff --git'))).filter((line, index, all) => /^(?:diff --git|---|\+\+\+|@@|[ +\-\\])/.test(line) && !all.slice(0, index).includes('Notes')).join('\n');
    const copy = path.join(root, 'copy');
    await fs.cp(dir, copy, { recursive: true });
    execFileSync('git', ['init', '-q'], { cwd: copy });
    execFileSync('git', ['apply', '-'], { cwd: copy, input: `${diff}\n` });
    await fs.rm(path.join(copy, '.git'), { recursive: true });
    await run({ apply: true });
    expect(await snapshotOf(copy)).toEqual(await snapshotOf());
  });

  it('says when there is nothing to fix', async () => {
    await write({ 'a.js': 'export const a = 1;\n' });
    await run();
    expect(text()).toMatch(/Nothing to fix/);
    await run({ apply: true });
    expect(await fs.readdir(dir)).toEqual(['a.js']);
  });
});

describe('qrypsol fix --apply', () => {
  it('applies only safe fixes, and keeps a backup of the original bytes', async () => {
    await useFixture();
    const before = await snapshotOf();
    const original = await fs.readFile(path.join(dir, 'server.ts'));
    await run({ apply: true });
    const server = await read('server.ts');
    expect(server).toContain("digest('sha256' /* qrypsol: was md5 */)");
    expect(server).toContain("minVersion: 'TLSv1.3'");
    // These wait for a review.
    expect(server).toContain("origin: '*'");
    expect(server).toContain('OPENAI_API_KEY = \'sk-proj-');
    expect(await read('nginx.conf')).toMatch(/ssl_protocols TLSv1\.3;\n.*\n.*\n\n.*Access-Control/);
    expect(await read('nginx.conf')).toContain('X-Content-Type-Options');
    expect(await read('auth.py')).toContain('from hashlib import sha256 as fingerprint');
    expect(await snapshotOf()).not.toEqual(before);

    const [stamp = ''] = (await fs.readdir(path.join(dir, BACKUP_DIR))).filter((name) => name !== '.gitignore');
    expect(stamp).toMatch(/^\d{4}-\d\d-\d\dT/);
    expect(await fs.readFile(path.join(dir, BACKUP_DIR, stamp, 'files/server.ts'))).toEqual(original);
    // Snapshots hold the old secrets, so Git must never see them.
    expect(await read(`${BACKUP_DIR}/.gitignore`)).toBe('*\n');
    if (process.platform !== 'win32') expect((await fs.stat(path.join(dir, BACKUP_DIR))).mode & 0o077).toBe(0);
  });

  it('improves the project, and the scorecard says by how much', async () => {
    await useFixture();
    const before = await scan(dir);
    await run({ apply: true, includeReview: true });
    const after = await scan(dir);
    expect(after.findings.length).toBeLessThan(before.findings.length - 15);
    expect(text()).toMatch(new RegExp(`Findings: ${before.findings.length} -> ${after.findings.length}`));
    // The grades of this project stay at zero, so the serious findings show the progress.
    const serious = ({ findings }: typeof before): number => findings.filter(({ severity }) => severity === 'CRITICAL' || severity === 'HIGH').length;
    expect(serious(after)).toBeLessThan(serious(before));
    expect(text()).toContain(`Critical and high: ${serious(before)} -> ${serious(after)}`);

    // A project whose problems can all be fixed goes from bad to good grades.
    await fs.rm(dir, { recursive: true });
    await write({
      'a.js': `${WEAK}export const b = createHash('sha1');\n`,
      'nginx.conf': 'server {\n  listen 443 ssl;\n  ssl_protocols SSLv3 TLSv1 TLSv1.1;\n}\n',
      'config.js': `export const stripe = '${fake('sk_live_', '7mQ2xVb9TkR4wLz8Nc3P')}';\nexport const cors = { origin: '*' };\n`,
    });
    const old = (await scan(dir)).scores;
    await run({ apply: true, includeReview: true });
    const { scores } = await scan(dir);
    expect(scores.security.score).toBeGreaterThan(old.security.score);
    expect(scores.quantum.score).toBeGreaterThan(old.quantum.score);
    const line = (label: string, from: { grade: string; score: number }, to: { grade: string; score: number }): string => `${label}: ${from.grade} (${from.score}) -> ${to.grade} (${to.score})`;
    expect(text()).toContain(line('Security hygiene', old.security, scores.security));
    expect(text()).toContain(line('Quantum readiness', old.quantum, scores.quantum));
  });

  it('leaves every script of the fixture without a syntax error', async () => {
    await useFixture();
    await run({ apply: true, includeReview: true });
    const files = Object.keys(await snapshotOf()).filter((name) => /\.[jt]sx?$/.test(name));
    expect(files.length).toBeGreaterThan(1);
    for (const name of files) expect(parse(await read(name), { sourceType: 'unambiguous', plugins: ['typescript', ...(name.endsWith('x') ? (['jsx'] as const) : [])] }).errors ?? [], name).toEqual([]);
    if (spawnSync('python3', ['--version']).status === 0) execFileSync('python3', ['-c', 'import ast,sys; ast.parse(open(sys.argv[1]).read())', path.join(dir, 'auth.py')]);
  });

  it('moves secrets out after a review, with only their names in .env.example', async () => {
    const key = fake('sk_live_', '7mQ2xVb9TkR4wLz8Nc3P');
    await write({ 'a.js': `const stripe = '${key}';\n` });
    await run({ apply: true });
    expect(await read('a.js')).toContain(key);
    expect(text()).toMatch(/1 more fix.*--include-review/);
    await run({ apply: true, includeReview: true });
    expect(await read('a.js')).toBe('const stripe = process.env.STRIPE_SECRET_KEY;\n');
    expect(await read('.env.example')).toMatch(/^STRIPE_SECRET_KEY=$/m);
    expect(await read('.env.example')).not.toContain(key);
    expect(text()).toMatch(/Git history/);
  });

  it('respects settings and comments', async () => {
    const files = {
      'a.js': `${IMPORT}createHash('md5'); // qrypsol-ignore pqc/md5 cache key\n`,
      'b.js': `${IMPORT}createHash('sha1');\n`,
      'old/c.js': WEAK,
      'skip/d.js': WEAK,
      '.qrypsolrc.json': '{"disabledRuleIds":["pqc/sha1"],"exclude":["old/"]}',
      '.qrypsolignore': 'skip/\n',
    };
    await write(files);
    await run({ apply: true, includeReview: true });
    for (const [name, content] of Object.entries(files)) expect(await read(name), name).toBe(content);
    expect(text()).toMatch(/Nothing to fix/);
  });

  it('does not touch an .env.example that the settings exclude', async () => {
    await write({ 'a.js': `const stripe = '${fake('sk_live_', '7mQ2xVb9TkR4wLz8Nc3P')}';\n`, '.env.example': 'A=1\n', '.qrypsolignore': '.env.example\n' });
    await run({ apply: true, includeReview: true });
    expect(await read('.env.example')).toBe('A=1\n');
    expect(await read('a.js')).toContain('process.env.STRIPE_SECRET_KEY');
  });

  it('keeps a byte order mark, line endings, the mode and everything around a fix', async () => {
    const source = `\uFEFF#!/usr/bin/env node\r\n${WEAK.replaceAll('\n', '\r\n')}// ünï ✓`;
    await write({ 'a.js': source });
    await fs.chmod(path.join(dir, 'a.js'), 0o755);
    await run({ apply: true });
    expect(await read('a.js')).toBe(source.replace("'md5'", "'sha256' /* qrypsol: was md5 */"));
    if (process.platform !== 'win32') expect((await fs.stat(path.join(dir, 'a.js'))).mode & 0o777).toBe(0o755);
  });

  it('refuses a file that is not UTF-8, and says so', async () => {
    const latin = Buffer.concat([Buffer.from(WEAK), Buffer.from([0x2f, 0x2f, 0xe9, 0x0a])]);
    await write({ 'a.js': latin, 'b.js': WEAK });
    await run({ apply: true });
    expect(await fs.readFile(path.join(dir, 'a.js'))).toEqual(latin);
    expect(await read('b.js')).toContain('sha256');
    expect(text()).toMatch(/a\.js.*not UTF-8/);
  });

  it('works on one file, with the settings of its project', async () => {
    await write({ '.qrypsolignore': 'gen/\n', 'src/a.js': WEAK, 'src/b.js': WEAK, 'gen/c.js': WEAK });
    await run({ apply: true }, path.join(dir, 'src/a.js'));
    expect(await read('src/a.js')).toContain('sha256');
    expect(await read('src/b.js')).toBe(WEAK);
    expect(await fs.readdir(dir)).toContain(BACKUP_DIR);
    await run({ apply: true }, path.join(dir, 'gen/c.js'));
    expect(await read('gen/c.js')).toBe(WEAK);
  });

  it('is finished after one run', async () => {
    await useFixture();
    await run({ apply: true, includeReview: true });
    const once = await snapshotOf();
    await run({ apply: true, includeReview: true });
    expect(await snapshotOf()).toEqual(once);
  });

  it('puts everything back when one file cannot be written', async () => {
    if (process.platform === 'win32' || process.getuid?.() === 0) return;
    await write({ 'a.js': WEAK, 'b.js': WEAK });
    await fs.chmod(path.join(dir, 'b.js'), 0o444);
    const before = await snapshotOf();
    await expect(run({ apply: true })).rejects.toThrow(/b\.js.*Nothing was changed/s);
    expect(await snapshotOf()).toEqual(before);
  });

  it('never lets the scanner read its backups', async () => {
    await useFixture();
    await run({ apply: true });
    const { findings } = await scan(dir);
    expect(findings.filter(({ file }) => file.includes(BACKUP_DIR))).toEqual([]);
  });

  it('explains options that do not fit together', async () => {
    await write({ 'a.js': WEAK });
    await expect(run({ apply: true, dryRun: true })).rejects.toThrow(/--dry-run/);
    await expect(run({ rollback: true, apply: true })).rejects.toThrow(/--rollback/);
    await expect(run({ includeReview: true, force: true })).rejects.toThrow(/--force/);
    await expect(run({}, path.join(dir, 'missing'))).rejects.toThrow(/Nothing found/);
  });
});

describe('qrypsol fix --rollback', () => {
  it('restores the exact bytes, and removes files that the fix created', async () => {
    await useFixture();
    await fs.rm(path.join(dir, '.env.example'));
    const before = await snapshotOf();
    await run({ apply: true, includeReview: true });
    expect(await read('.env.example')).toContain('OPENAI_API_KEY=');
    await run({ rollback: true });
    expect(await snapshotOf()).toEqual(before);
    expect(text()).toMatch(/Restored \d+ files/);
    // Nothing is left, not even the copies of the secrets.
    expect(await fs.readdir(dir)).not.toContain(BACKUP_DIR);
    await expect(run({ rollback: true })).rejects.toThrow(/no backup/i);
  });

  it('goes back one step at a time', async () => {
    await write({ 'a.js': WEAK, 'cors.js': "export const cors = { origin: '*' };\n" });
    const first = await snapshotOf();
    await run({ apply: true });
    const second = await snapshotOf();
    await run({ apply: true, includeReview: true });
    await run({ rollback: true });
    expect(await snapshotOf()).toEqual(second);
    await run({ rollback: true });
    expect(await snapshotOf()).toEqual(first);
  });

  it('does not overwrite work that was done after the fix, unless it is told to', async () => {
    await write({ 'a.js': WEAK, 'b.js': WEAK });
    await run({ apply: true });
    const fixed = await read('b.js');
    await fs.appendFile(path.join(dir, 'a.js'), '// new work\n');
    await expect(run({ rollback: true })).rejects.toThrow(/a\.js.*--force/s);
    expect(await read('a.js')).toContain('// new work');
    expect(await read('b.js')).toBe(fixed);
    await run({ rollback: true, force: true });
    expect(await read('a.js')).toBe(WEAK);
  });

  it('refuses a backup that points outside the project, or that was changed', async () => {
    const target = path.join(root, 'outside.txt');
    await fs.writeFile(target, 'mine');
    const forge = async (name: string, content = 'evil', sha = createHash('sha256').update(content).digest('hex')): Promise<void> => {
      const stamp = path.join(dir, BACKUP_DIR, '2026-01-01T00-00-00-000Z');
      await fs.rm(path.join(dir, BACKUP_DIR), { recursive: true, force: true });
      await fs.mkdir(path.join(stamp, 'files'), { recursive: true });
      await fs.writeFile(path.join(stamp, 'files', path.basename(name)), content);
      await fs.writeFile(path.join(stamp, 'manifest.json'), JSON.stringify({ version: 1, files: [{ path: name, before: sha, after: createHash('sha256').update('mine').digest('hex'), mode: 0o644 }] }));
    };
    for (const name of ['../outside.txt', target, 'a/../../outside.txt', '..\\outside.txt', '.git/hooks/pre-commit']) {
      await forge(name);
      await expect(rollback(dir, { force: true }), name).rejects.toThrow(/damaged|outside/);
    }
    // A link inside the project that leads out of it.
    await fs.symlink(root, path.join(dir, 'link'));
    await forge('link/outside.txt');
    await expect(rollback(dir, { force: true })).rejects.toThrow(/damaged|outside/);
    expect(await fs.readFile(target, 'utf8')).toBe('mine');
    await write({ 'a.js': 'mine' });
    await forge('a.js', 'evil', 'f'.repeat(64));
    await expect(rollback(dir, { force: true })).rejects.toThrow(/damaged/);
    expect(await read('a.js')).toBe('mine');
  });

  it('does not write a backup through a link', async () => {
    const outside = path.join(root, 'outside');
    await fs.mkdir(outside);
    await write({ 'a.js': WEAK });
    await fs.symlink(outside, path.join(dir, BACKUP_DIR));
    await expect(run({ apply: true })).rejects.toThrow(/link/);
    expect(await fs.readdir(outside)).toEqual([]);
    expect(await read('a.js')).toBe(WEAK);
  });

  it('knows the latest of several backups', async () => {
    for (const name of ['2026-01-02T00-00-00-000Z', '2026-01-10T00-00-00-000Z', '2025-12-31T00-00-00-000Z', 'notes']) await fs.mkdir(path.join(dir, BACKUP_DIR, name), { recursive: true });
    expect(await latestSnapshot(dir)).toBe('2026-01-10T00-00-00-000Z');
  });
});

describe('qrypsol fix --interactive', () => {
  const answers = (...list: string[]): FixCommandOptions => ({ interactive: true, ask: () => Promise.resolve(list.shift() ?? 'q') });
  const files = { 'a.js': `${IMPORT}createHash('md5');\ncreateHash('sha1');\ncreateHash('md5');\n`, 'b.js': "export const cors = { origin: '*' };\n" };

  it('applies the fixes that were accepted', async () => {
    await write(files);
    await run(answers('y', 'n', 'y', 'y'));
    expect(await read('a.js')).toBe(`${IMPORT}createHash('sha256' /* qrypsol: was md5 */);\ncreateHash('sha1');\ncreateHash('sha256' /* qrypsol: was md5 */);\n`);
    expect(await read('b.js')).toContain('ALLOWED_ORIGIN');
    expect(text()).toMatch(/\[1\/4\]/);
    await run({ rollback: true });
    expect(await read('a.js')).toBe(files['a.js']);
  });

  it('accepts the rest with a, but still asks about fixes that need a review', async () => {
    await write(files);
    await run(answers('n', 'a', 'n'));
    expect(await read('a.js')).toBe(`${IMPORT}createHash('md5');\ncreateHash('sha256' /* qrypsol: was sha1 */);\ncreateHash('sha256' /* qrypsol: was md5 */);\n`);
    expect(await read('b.js')).toBe(files['b.js']);
  });

  it('stops with q, and keeps what was accepted before', async () => {
    await write(files);
    await run(answers('y', 'q'));
    expect((await read('a.js')).match(/sha256/g)).toHaveLength(1);
    expect(await read('b.js')).toBe(files['b.js']);
  });

  it('asks again after an answer that it does not know, and writes nothing without a yes', async () => {
    await write(files);
    await run(answers('maybe', '', 'n', 'n', 'n', 'n'));
    expect(await read('a.js')).toBe(files['a.js']);
    expect(text()).toMatch(/y = apply/);
    expect(await fs.readdir(dir)).not.toContain(BACKUP_DIR);
  });
});

describe('the built command', () => {
  const cli = (...args: string[]): { status: number | null; out: string } => {
    const { status, stdout, stderr } = spawnSync(process.execPath, [CLI, 'fix', ...args], { cwd: dir, encoding: 'utf8', input: '', env: { ...process.env, NO_COLOR: '1', FORCE_COLOR: undefined } });
    return { status, out: stdout + stderr };
  };

  it('previews, applies and rolls back', async () => {
    await useFixture();
    const before = await snapshotOf();
    expect(cli('.')).toMatchObject({ status: 0, out: expect.stringContaining('Dry run') as unknown });
    expect(await snapshotOf()).toEqual(before);
    expect(cli('.', '--apply')).toMatchObject({ status: 0, out: expect.stringMatching(/Before and after/) as unknown });
    expect(await snapshotOf()).not.toEqual(before);
    expect(cli('--rollback')).toMatchObject({ status: 0, out: expect.stringContaining('Restored') as unknown });
    expect(await snapshotOf()).toEqual(before);
  });

  it('does not wait for answers without a terminal', async () => {
    await write({ 'a.js': WEAK });
    expect(cli('.', '--interactive')).toMatchObject({ status: 1, out: expect.stringMatching(/terminal/) as unknown });
    expect(await read('a.js')).toBe(WEAK);
  });
});
