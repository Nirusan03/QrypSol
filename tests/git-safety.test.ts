import { execFileSync } from 'node:child_process';
import { existsSync, mkdtempSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { runAttest } from '../src/commands/attest.js';
import { scanDiff } from '../src/diff/diff.js';
import { checkStaged } from '../src/guard/check.js';
import { findGit } from '../src/guard/git.js';
import { scanHistory } from '../src/history/scan.js';
import { TestRepo } from './helpers.js';

let repo: TestRepo;
let out: string;
let marker: string;
beforeEach(() => {
  repo = new TestRepo();
  out = mkdtempSync(path.join(os.tmpdir(), 'qrypsol-safety-'));
  marker = path.join(out, 'started');
  vi.spyOn(console, 'log').mockImplementation(() => undefined);
});
afterEach(() => {
  vi.restoreAllMocks();
  repo.remove();
  rmSync(out, { recursive: true, force: true, maxRetries: 5 });
});

/** A command for the settings of Git, which runs it with sh, also on Windows. */
const trap = (): string => `echo started > "${marker.replaceAll('\\', '/')}";:`;
/** What reads a repository with Git. */
const COMMANDS: Record<string, (dir: string) => Promise<unknown>> = {
  history: (dir) => scanHistory(dir),
  attest: (dir) => runAttest(dir, { algorithm: 'ed25519', output: path.join(out, 'reports') }),
  diff: (dir) => scanDiff(dir),
  'guard run': (dir) => checkStaged(dir),
};

describe('a repository with settings that start a program', () => {
  /** The traps, and a plain Git command that walks into each of them. */
  const TRAPS: [name: string, set: () => void, plain: string[]][] = [
    ['core.fsmonitor', () => repo.git('config', 'core.fsmonitor', trap()), ['status']],
    ['filter.x.clean', () => repo.git('config', 'filter.x.clean', trap()), ['diff']],
    ['filter.x.process', () => repo.git('config', 'filter.x.process', trap()), ['diff']],
    ['a filter that is required', () => (repo.git('config', 'filter.x.required', 'true'), repo.git('config', 'filter.x.clean', trap())), ['diff']],
    ['diff.external', () => repo.git('config', 'diff.external', trap()), ['diff']],
    ['diff.x.command', () => repo.git('config', 'diff.x.command', trap()), ['diff']],
    ['diff.x.textconv', () => repo.git('config', 'diff.x.textconv', trap()), ['diff']],
    ['core.hooksPath', () => (repo.write({ 'hooks/post-index-change': `#!/bin/sh\n${trap()}\n` }), repo.git('update-index', '--add', '--chmod=+x', 'hooks/post-index-change'), repo.git('checkout-index', '-f', 'hooks/post-index-change'), repo.git('config', 'core.hooksPath', 'hooks')), ['status']],
  ];

  it.each(TRAPS)('does not fall for %s', async (_name, set, plain) => {
    repo.commit({ 'a.js': 'const a = 1;\n', '.gitattributes': '*.js diff=x filter=x\n' });
    set();
    // The same size, so Git has to read the file to see the change.
    repo.write({ 'a.js': 'const a = 2;\n' });
    for (const [command, run] of Object.entries(COMMANDS)) {
      await run(repo.dir);
      expect(existsSync(marker), command).toBe(false);
    }
    try {
      repo.git(...plain);
    } catch {
      // Git complains about a filter that returns nothing.
    }
    expect(existsSync(marker), 'the trap itself').toBe(true);
  });

  it('refuses a filter whose name hides it from the settings of a command', async () => {
    repo.commit({ 'a.js': 'const a = 1;\n', '.gitattributes': '*.js filter=a=b\n' });
    repo.git('config', 'filter.a=b.clean', trap());
    repo.write({ 'a.js': 'const a = 2;\n' });
    await expect(scanDiff(repo.dir)).rejects.toThrow(/filter.*a=b.*Remove it from \.git\/config/s);
    expect(existsSync(marker)).toBe(false);
  });

  it('still sees what changed', async () => {
    repo.commit({ 'a.js': '1;\n', '.gitattributes': '*.js filter=x\n' });
    repo.git('config', 'filter.x.clean', 'cat');
    repo.write({ 'a.js': "import { createHash } from 'node:crypto';\ncreateHash('md5');\n" });
    expect((await scanDiff(repo.dir)).findings.map(({ ruleId, line }) => `${ruleId}@${line}`)).toEqual(['pqc/md5@2']);
  });
});

describe('a repository without all of its files', () => {
  /** A partial clone. The program that it names as its server would be started to get the missing files. */
  const partialClone = (): string => {
    repo.commit({ 'a.js': 'const a = 1;\n', 'b.js': '1;\n' });
    repo.commit({ 'a.js': 'const a = 2;\nconst b = 3;\n' });
    repo.git('config', 'uploadpack.allowFilter', 'true');
    const clone = path.join(out, 'clone');
    execFileSync('git', ['clone', '--quiet', '--filter=blob:none', `file://${repo.dir.replaceAll('\\', '/').replace(/^(?=[A-Za-z]:)/, '/')}`, clone], { env: repo.env, stdio: 'ignore' });
    execFileSync('git', ['config', 'remote.origin.uploadpack', `${trap()} git-upload-pack`], { cwd: clone, env: repo.env });
    // It would still run in the background when the folder is removed.
    execFileSync('git', ['config', 'maintenance.auto', 'false'], { cwd: clone, env: repo.env });
    return clone;
  };

  it.each<[string, (dir: string) => Promise<unknown>]>([
    ['history', (dir) => scanHistory(dir)],
    ['diff', (dir) => scanDiff(dir, 'HEAD~1')],
    ['attest', (dir) => runAttest(dir, { algorithm: 'ed25519', output: path.join(out, 'reports'), commit: 'HEAD~1' })],
  ])('%s downloads nothing, and says what is missing', async (_name, run) => {
    const clone = partialClone();
    await expect(run(clone)).rejects.toThrow(/partial clone.*git fetch --refetch --no-filter/s);
    expect(existsSync(marker)).toBe(false);
    expect(existsSync(path.join(out, 'reports'))).toBe(false);
    // What the message asks for helps.
    execFileSync('git', ['config', '--unset', 'remote.origin.uploadpack'], { cwd: clone, env: repo.env });
    execFileSync('git', ['fetch', '--quiet', '--refetch', '--no-filter'], { cwd: clone, env: repo.env, stdio: 'ignore' });
    await run(clone);
  });
});

describe('finding Git', () => {
  it('never takes the one that lies in the project', async () => {
    repo.commit({ 'a.js': '1;\n' });
    // Last, because on Windows the next command of the test would start it.
    repo.write({ git: 'not a program', 'git.exe': 'not a program' });
    expect((await scanHistory(repo.dir)).commits).toBe(1);
  });

  it('only looks in the folders of PATH that are the same everywhere', () => {
    const exists = (file: string): boolean => /git\.exe$/.test(file);
    expect(findGit('win32', '.;tools;;"C:\\Program Files\\Git\\cmd";D:\\git', exists)).toBe('C:\\Program Files\\Git\\cmd\\git.exe');
    expect(() => findGit('win32', '.;tools', exists)).toThrow(/Git was not found/);
    expect(findGit('darwin', '/usr/bin', () => false)).toBe('git');
  });
});
