import { execFileSync, spawnSync } from 'node:child_process';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { stripVTControlCharacters } from 'node:util';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { checkStaged } from '../src/guard/check.js';
import { installHook, uninstallHook } from '../src/guard/hook.js';
import { renderGuard } from '../src/reporters/guard.js';
import { fake } from './helpers.js';

const STRIPE = fake('sk_', 'live_', 'a8Kd72mVx91LpQz40TnB');
const SECRET = `const key = '${STRIPE}';\n`;
const MD5 = "import { createHash } from 'node:crypto';\nexport const id = (s) => createHash('md5').update(s).digest('hex');\n";

/** Windows has no executable bit, and does not allow quotes, tabs and line breaks in file names. */
const isWindows = process.platform === 'win32';

let dir: string;
let env: NodeJS.ProcessEnv;
let saved: NodeJS.ProcessEnv;

beforeEach(() => {
  dir = realpathSync(mkdtempSync(path.join(os.tmpdir(), 'qrypsol guard-')));
  // Settings of the machine that runs the tests, such as a global core.hooksPath, must not leak in.
  env = { PATH: process.env['PATH'], HOME: dir, GIT_CONFIG_GLOBAL: path.join(dir, 'global.gitconfig'), GIT_CONFIG_NOSYSTEM: '1' };
  saved = { ...process.env };
  for (const key of Object.keys(process.env)) if (key.startsWith('GIT_')) delete process.env[key];
  Object.assign(process.env, env);
  dir = path.join(dir, "it's a repo");
  mkdirSync(dir);
  git('init', '-q', '-b', 'main');
  git('config', 'user.name', 'Test');
  git('config', 'user.email', 'test@example.com');
});
afterEach(() => {
  process.env = saved;
  rmSync(path.dirname(dir), { recursive: true, force: true });
});

const git = (...args: string[]): string => execFileSync('git', args, { cwd: dir, env, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
const write = (name: string, content: string | Buffer): void => {
  const file = path.join(dir, name);
  mkdirSync(path.dirname(file), { recursive: true });
  writeFileSync(file, content);
};
const stage = (files: Record<string, string>): void => {
  for (const [name, content] of Object.entries(files)) write(name, content);
  git('add', '-A');
};
const commit = (files: Record<string, string>): void => {
  stage(files);
  git('commit', '-q', '--no-verify', '-m', 'x');
};
const blocked = async (): Promise<string[]> => (await checkStaged(dir)).blocking.map(({ ruleId, file, line }) => `${ruleId} ${file}:${line}`);

describe('staged files', () => {
  it('blocks a critical secret, also before the first commit', async () => {
    stage({ 'pay.js': SECRET });
    expect(await blocked()).toEqual(['secret/stripe-live-key pay.js:1']);
  });

  it('reads what is staged, not what is on disk', async () => {
    stage({ 'pay.js': SECRET });
    write('pay.js', 'fixed();\n');
    expect(await blocked()).toHaveLength(1);
    git('add', '-A');
    write('pay.js', SECRET);
    expect(await blocked()).toEqual([]);
  });

  it('ignores files that are not staged and files that are deleted', async () => {
    commit({ 'pay.js': SECRET });
    write('other.js', SECRET);
    git('rm', '-q', 'pay.js');
    expect(await checkStaged(dir)).toMatchObject({ blocking: [], files: 0 });
  });

  it('blocks a critical secret even when an earlier commit let it in', async () => {
    commit({ 'pay.js': SECRET });
    stage({ 'pay.js': `${SECRET}run();\n` });
    expect(await blocked()).toHaveLength(1);
  });

  it('blocks quantum-vulnerable crypto only when it is new', async () => {
    commit({ 'id.js': MD5 });
    stage({ 'id.js': `// moved down\n\n${MD5}` });
    expect(await blocked()).toEqual([]);
    stage({ 'id.js': `${MD5}export const b = (s) => createHash('md5').update(s).digest('hex');\n` });
    expect(await blocked()).toEqual(['pqc/md5 id.js:3']);
    stage({ 'id.js': `${MD5}export const b = (s) => createHash('sha1').update(s).digest('hex');\n` });
    expect(await blocked()).toEqual(['pqc/sha1 id.js:3']);
  });

  it('treats a stronger use turned into a weaker one as new', async () => {
    const key = (bits: number): string => `const { generateKeyPairSync } = require('crypto');\ngenerateKeyPairSync('rsa', { modulusLength: ${bits} });\n`;
    commit({ 'k.js': key(4096) });
    stage({ 'k.js': key(1024) });
    expect(await blocked()).toHaveLength(1);
  });

  it('follows renames', async () => {
    commit({ 'a/id.js': `${MD5}${'// filler line\n'.repeat(20)}` });
    mkdirSync(path.join(dir, 'b'));
    git('mv', 'a/id.js', 'b/id.js');
    expect(await blocked()).toEqual([]);
  });

  it('lets low findings and lesser secrets pass, and mentions the latter', async () => {
    stage({ 'tls.go': 'package a\nimport "crypto/tls"\nvar c = tls.Config{MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS13}\n', 'a.js': "const token = 'q7Rk2vXp9LmTz4Wc8NbY';\n" });
    const result = await checkStaged(dir);
    expect(result.blocking).toEqual([]);
    expect(result.warnings.map(({ ruleId }) => ruleId)).toEqual(['secret/generic']);
  });

  it('honours inline comments, .qrypsolignore and .qrypsolrc.json', async () => {
    stage({ 'a.js': `// qrypsol-ignore secret/stripe-live-key fake\n${SECRET}`, 'fixtures/b.js': SECRET, 'c.js': MD5, '.qrypsolignore': 'fixtures/\n', '.qrypsolrc.json': '{"disabledRuleIds":["pqc/md5"]}' });
    expect(await blocked()).toEqual([]);
  });

  it('checks committed build output for secrets only', async () => {
    stage({ 'dist/a.js': SECRET, 'dist/b.js': MD5 });
    expect(await blocked()).toEqual(['secret/stripe-live-key dist/a.js:1']);
  });

  it('copes with odd names, binary files, links and many files', async () => {
    const files = Object.fromEntries(Array.from({ length: 300 }, (_, i) => [`src/f${i}.js`, `export const a = ${i};\n`]));
    stage({ ...files, [isWindows ? "with 'quotes' and ünïcode.js" : 'with "quotes"\tand ünïcode\n.js']: SECRET, 'empty.js': '' });
    write('image.dat', Buffer.from([0, 1, 2, ...Buffer.from(SECRET)]));
    symlinkSync('src/f0.js', path.join(dir, 'link.js'));
    git('add', '-A');
    const result = await checkStaged(dir);
    expect(result.blocking).toHaveLength(1);
    expect(result.files).toBe(302);
  });

  it('says what to do outside of a repository', async () => {
    await expect(checkStaged(path.dirname(dir))).rejects.toThrow(/not inside a Git repository/i);
  });
});

describe('report', () => {
  it('shows a redacted line, how to bypass and how to accept a finding', async () => {
    stage({ 'pay.js': SECRET });
    const text = stripVTControlCharacters(renderGuard(await checkStaged(dir)));
    expect(text).toContain('pay.js:1');
    expect(text).toContain('sk_live_[REDACTED]');
    expect(text).not.toContain(STRIPE);
    expect(text).toContain('git commit --no-verify');
    expect(text).toContain('qrypsol-ignore');
  });
});

describe('hook', () => {
  const hook = (): string => path.join(dir, '.git/hooks/pre-commit');
  /** Stands in for the installed command, so that these tests need no build. */
  const command = (exit: number): void => {
    write('node_modules/.bin/qrypsol', `#!/bin/sh\necho "called: $*"\nexit ${exit}\n`);
    chmodSync(path.join(dir, 'node_modules/.bin/qrypsol'), 0o755);
  };
  const tryCommit = (...args: string[]): { status: number | null; output: string } => {
    const { status, stdout, stderr } = spawnSync('git', ['commit', '-m', 'x', ...args], { cwd: dir, env, encoding: 'utf8' });
    return { status, output: stdout + stderr };
  };

  beforeEach(() => write('.git/info/exclude', 'node_modules\n'));

  it('is an executable shell script that asks Git for staged files only', async () => {
    expect((await installHook(dir)).status).toBe('installed');
    const text = readFileSync(hook(), 'utf8');
    expect(text).toMatch(/^#!\/bin\/sh\n/);
    expect(text).toContain('git diff --cached --name-only');
    expect(text).toContain('--no-verify');
    if (!isWindows) expect(statSync(hook()).mode & 0o111).toBe(0o111);
    execFileSync('sh', ['-n', hook()]);
  });

  it('lets the commit through when the check passes, and stops it when it fails', async () => {
    await installHook(dir);
    write('a.js', 'a();\n');
    git('add', 'a.js');
    command(1);
    expect(tryCommit()).toMatchObject({ status: 1, output: expect.stringContaining('called: guard run') });
    expect(tryCommit('--no-verify').status).toBe(0);
    command(0);
    write('b.js', 'b();\n');
    git('add', 'b.js');
    expect(tryCommit().status).toBe(0);
  });

  it('does not start QrypSol when nothing is staged', async () => {
    await installHook(dir);
    command(1);
    expect(tryCommit('--allow-empty')).toMatchObject({ status: 0, output: expect.not.stringContaining('called') });
  });

  // The folder with links to sh and git stands in for a PATH without QrypSol, which does not work with Git for Windows.
  it.skipIf(isWindows)('stops the commit when QrypSol is gone', async () => {
    await installHook(dir, { node: '/nowhere/node', cli: '/nowhere/cli.js' });
    write('a.js', 'a();\n');
    git('add', 'a.js');
    const bin = path.join(path.dirname(dir), 'bin');
    mkdirSync(bin);
    for (const name of ['git', 'sh']) symlinkSync(execFileSync('which', [name], { encoding: 'utf8' }).trim(), path.join(bin, name));
    const { status, stderr } = spawnSync('sh', [hook()], { cwd: dir, env: { ...env, PATH: bin }, encoding: 'utf8' });
    expect(status).toBe(1);
    expect(stderr).toMatch(/not found[\s\S]*--no-verify/);
  });

  it('can be installed twice, and leaves nothing behind when removed', async () => {
    await installHook(dir);
    const first = readFileSync(hook(), 'utf8');
    expect((await installHook(dir)).status).toBe('updated');
    expect(readFileSync(hook(), 'utf8')).toBe(first);
    expect((await uninstallHook(dir)).status).toBe('removed');
    expect(existsSync(hook())).toBe(false);
    expect((await uninstallHook(dir)).status).toBe('absent');
  });

  it('keeps the hook that was there before', async () => {
    const before = '#!/usr/bin/env bash\nset -euo pipefail\necho "own check"\n';
    write('.git/hooks/pre-commit', before);
    chmodSync(hook(), 0o755);
    expect((await installHook(dir)).status).toBe('added');
    command(0);
    write('a.js', 'a();\n');
    git('add', 'a.js');
    expect(tryCommit().output).toMatch(/called: guard run[\s\S]*own check/);
    expect((await uninstallHook(dir)).status).toBe('removed');
    expect(readFileSync(hook(), 'utf8')).toBe(before);
  });

  it('refuses hooks it cannot extend safely', async () => {
    write('.git/hooks/pre-commit', '#!/usr/bin/env python3\nprint("x")\n');
    chmodSync(hook(), 0o755);
    await expect(installHook(dir)).rejects.toThrow(/python3[\s\S]*qrypsol guard run/);
    expect(readFileSync(hook(), 'utf8')).toBe('#!/usr/bin/env python3\nprint("x")\n');

    write('.git/hooks/pre-commit', '#!/bin/sh\nexit 0\n');
    chmodSync(hook(), 0o644);
    if (!isWindows) await expect(installHook(dir)).rejects.toThrow(/not executable/);

    rmSync(hook());
    write('scripts/hook.sh', '#!/bin/sh\n');
    symlinkSync('../../scripts/hook.sh', hook());
    await expect(installHook(dir)).rejects.toThrow(/link/);
  });

  it('respects core.hooksPath, but never writes outside of the repository', async () => {
    git('config', 'core.hooksPath', '.githooks');
    await installHook(dir);
    expect(existsSync(path.join(dir, '.githooks/pre-commit'))).toBe(true);
    git('config', 'core.hooksPath', path.join(path.dirname(dir), 'shared-hooks'));
    await expect(installHook(dir)).rejects.toThrow(/outside of this repository/);
    git('config', 'core.hooksPath', '.husky/_');
    await expect(installHook(dir)).rejects.toThrow(/Husky[\s\S]*npx qrypsol guard run/);
  });

  it('works from a subfolder and in a linked worktree', async () => {
    commit({ 'sub/a.js': 'a();\n' });
    await installHook(path.join(dir, 'sub'));
    expect(existsSync(hook())).toBe(true);
    const linked = path.join(path.dirname(dir), 'linked');
    git('worktree', 'add', '-q', linked);
    expect((await installHook(linked)).status).toBe('updated');
  });

  it.runIf(existsSync('dist/cli.js'))('stops a real commit with the built command', async () => {
    const cli = path.resolve('dist/cli.js');
    execFileSync(process.execPath, [cli, 'guard', 'install'], { cwd: dir, env });
    stage({ 'pay.js': SECRET });
    const failed = tryCommit();
    expect(failed.status).toBe(1);
    expect(failed.output).toContain('secret/stripe-live-key');
    expect(failed.output).not.toContain(STRIPE);
    stage({ 'pay.js': "const key = process.env.STRIPE_KEY;\n" });
    expect(tryCommit().status).toBe(0);
    execFileSync(process.execPath, [cli, 'guard', 'uninstall'], { cwd: dir, env });
    expect(existsSync(hook())).toBe(false);
  });
});
