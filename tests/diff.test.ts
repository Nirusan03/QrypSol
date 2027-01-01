import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, rmSync, symlinkSync } from 'node:fs';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { parseHunks, scanDiff } from '../src/diff/diff.js';
import { CLI, fake, TestRepo } from './helpers.js';

const AWS = fake('AKIA', 'Q7RZP2MX', '4LTN8WDK');
const MD5 = "import { createHash } from 'node:crypto';\nexport const id = (s) => createHash('md5').update(s).digest('hex');\n";
const SHA1_LINE = "export const old = (s) => createHash('sha1').update(s).digest('hex');\n";

let repo: TestRepo;
beforeEach(() => {
  repo = new TestRepo();
});
afterEach(() => repo.remove());

const found = async (base?: string, cwd = repo.dir): Promise<string[]> => (await scanDiff(cwd, base)).findings.map(({ ruleId, file, line }) => `${ruleId} ${file}:${line}`);
const cli = (args: string[], cwd = repo.dir): { status: number | null; stdout: string } => {
  const { status, stdout, stderr } = spawnSync(process.execPath, [CLI, ...args], { cwd, env: repo.env, encoding: 'utf8' });
  return { status, stdout: stdout + stderr };
};

describe('parsing hunks', () => {
  it('collects added lines and is not confused by content that looks like a header', () => {
    const patch = [
      'diff --git a/a b.js b/a b.js',
      'index 1..2 100644',
      '--- a/a b.js',
      '+++ b/a b.js\t',
      '@@ -1,2 +1,3 @@ function x() {',
      '--- a/fake',
      '-old',
      '+++ b/fake',
      '+@@ -9,9 +9,9 @@',
      '+new',
      '\\ No newline at end of file',
      '@@ -10 +12 @@',
      '-x',
      '+y',
      'diff --git "a/tab\\there\\303\\251.js" "b/tab\\there\\303\\251.js"',
      '--- /dev/null',
      '+++ "b/tab\\there\\303\\251.js"',
      '@@ -0,0 +1 @@',
      '+z',
      'diff --git a/bin b/bin',
      'Binary files a/bin and b/bin differ',
      '',
    ].join('\n');
    const lines = parseHunks(patch);
    expect([...lines].map(([file, added]) => [file, [...added]])).toEqual([
      ['a b.js', [1, 2, 3, 12]],
      ['tab\there\u00e9.js', [1]],
    ]);
  });
});

describe('qrypsol diff', () => {
  it('ignores legacy findings on lines that did not change', async () => {
    repo.commit({ 'hash.js': MD5 });
    repo.write({ 'hash.js': `${MD5}${SHA1_LINE}` });
    expect(await found()).toEqual(['pqc/sha1 hash.js:3']);
  });

  it('reports nothing for an unchanged project or a harmless change', async () => {
    repo.commit({ 'hash.js': MD5 });
    expect(await found()).toEqual([]);
    repo.write({ 'hash.js': `// A comment\n${MD5}` });
    expect(await found()).toEqual([]);
  });

  it('reports a changed line that is still vulnerable', async () => {
    repo.commit({ 'hash.js': MD5 });
    repo.write({ 'hash.js': MD5.replace("digest('hex')", "digest('base64')") });
    expect(await found()).toEqual(['pqc/md5 hash.js:2']);
  });

  it('reports a secret that was swapped for another one, and not one that only moved', async () => {
    const line = (value: string): string => `const password = '${value}';\n`;
    repo.commit({ 'a.js': `${line('tr0ub4dor-Horse-Staple-91')}const a = 1;\nconst b = 2;\n` });
    repo.write({ 'a.js': `const a = 1;\nconst b = 2;\n${line('tr0ub4dor-Horse-Staple-91')}` });
    expect(await found()).toEqual([]);
    repo.write({ 'a.js': `${line('m4nzanita-Lodge-Cobalt-58')}const a = 1;\nconst b = 2;\n` });
    expect(await found()).toEqual(['secret/generic a.js:1']);
  });

  it('reports the added copy of a line, not the old one', async () => {
    repo.commit({ 'a.js': `${MD5}// end\n` });
    repo.write({ 'a.js': `${MD5}// end\n${MD5.split('\n')[1]}\n` });
    expect(await found()).toEqual(['pqc/md5 a.js:4']);
  });

  it('reports a finding on an old line when a change next to it caused it', async () => {
    const key = (bits: number): string => `import { generateKeyPairSync } from 'node:crypto';\nexport const k = generateKeyPairSync('rsa', {\n  modulusLength: ${bits},\n});\n`;
    repo.commit({ 'key.js': key(3072) });
    repo.write({ 'key.js': key(1024) });
    expect(await found()).toEqual(['pqc/rsa-keygen key.js:2']);
  });

  it('covers staged, unstaged and untracked files, and respects .gitignore', async () => {
    repo.commit({ '.gitignore': 'ignored.js\n', 'a.js': '1;\n', 'b.js': '1;\n' });
    repo.write({ 'a.js': MD5 });
    repo.git('add', 'a.js');
    repo.write({ 'b.js': MD5, 'new file.js': MD5, 'ignored.js': MD5 });
    expect(await found()).toEqual(['pqc/md5 a.js:2', 'pqc/md5 b.js:2', 'pqc/md5 new file.js:2']);
  });

  it('compares a branch with main by default, and with HEAD on main', async () => {
    repo.commit({ 'legacy.js': MD5 });
    repo.git('switch', '-q', '-c', 'feature');
    repo.commit({ 'feature.js': MD5 });
    repo.git('switch', '-q', 'main');
    repo.commit({ 'later.js': MD5 });
    expect((await scanDiff(repo.dir)).base).toMatchObject({ name: 'HEAD' });
    expect(await found()).toEqual([]);
    repo.git('switch', '-q', 'feature');
    // What main got in the meantime is not part of this branch.
    expect((await scanDiff(repo.dir)).base).toMatchObject({ name: 'main' });
    expect(await found()).toEqual(['pqc/md5 feature.js:2']);
    expect(await found('main')).toEqual(['pqc/md5 feature.js:2']);
    expect(await found('HEAD')).toEqual([]);
  });

  it('includes commits that are not on the remote default branch yet', async () => {
    repo.commit({ 'legacy.js': MD5 });
    repo.git('update-ref', 'refs/remotes/origin/main', 'HEAD');
    repo.git('symbolic-ref', 'refs/remotes/origin/HEAD', 'refs/remotes/origin/main');
    repo.commit({ 'local.js': MD5 });
    expect((await scanDiff(repo.dir)).base).toMatchObject({ name: 'origin/main' });
    expect(await found()).toEqual(['pqc/md5 local.js:2']);
  });

  it('works before the first commit', async () => {
    repo.write({ 'a.js': MD5 });
    expect(await found()).toEqual(['pqc/md5 a.js:2']);
  });

  it('follows renames without reporting the old content', async () => {
    const long = MD5 + Array.from({ length: 30 }, (_, i) => `export const v${i} = ${i};\n`).join('');
    repo.commit({ 'old.js': long });
    repo.git('mv', 'old.js', 'moved.js');
    repo.write({ 'moved.js': `${long}${SHA1_LINE}` });
    expect(await found()).toEqual(['pqc/sha1 moved.js:33']);
  });

  it('handles names that Git has to quote, and settings that change the diff format', async () => {
    repo.git('config', 'diff.noprefix', 'true');
    repo.git('config', 'diff.mnemonicPrefix', 'true');
    repo.git('config', 'color.ui', 'always');
    repo.git('config', 'diff.external', 'false');
    // Windows allows neither tabs nor double quotes. Git quotes the accent on every system.
    const name = process.platform === 'win32' ? "src/quote'é.js" : 'src/tab\tquote"é.js';
    repo.commit({ [name]: '1;\n' });
    repo.write({ [name]: `1;\n${MD5}` });
    expect(await found()).toEqual([`pqc/md5 ${name}:3`]);
  });

  it.skipIf(process.platform === 'win32')('handles names with a space and a quote', async () => {
    const name = 'my notes/say "hi".js';
    repo.commit({ [name]: '1;\n' });
    repo.write({ [name]: `1;\n${MD5}` });
    expect(await found()).toEqual([`pqc/md5 ${name}:3`]);
  });

  it('works from a subfolder on the whole repository, with the settings of its root', async () => {
    repo.commit({ '.qrypsolignore': 'vendor/\n', '.qrypsolrc.json': '{"disabledRuleIds":["pqc/sha1"],"failOn":"high"}', 'sub/x.txt': '' });
    repo.write({ 'a.js': MD5 + SHA1_LINE, 'vendor/b.js': MD5 });
    expect(await found(undefined, path.join(repo.dir, 'sub'))).toEqual(['pqc/md5 a.js:2']);
  });

  it('skips deleted files, binaries, symlinks, submodule entries and build output', async () => {
    repo.commit({ 'gone.js': MD5, 'x.js': '1;\n' });
    rmSync(path.join(repo.dir, 'gone.js'));
    repo.write({ 'blob.js': Buffer.concat([Buffer.from([0]), Buffer.from(MD5)]), 'dist/out.js': MD5, 'dist/key.txt': `aws = "${AWS}"\n` });
    symlinkSync('/etc/hosts', path.join(repo.dir, 'link.js'));
    mkdirSync(path.join(repo.dir, 'nested'));
    spawnSync('git', ['init', '-q'], { cwd: path.join(repo.dir, 'nested'), env: repo.env });
    repo.git('add', 'dist');
    // Build output that goes into the repository still must not leak credentials.
    expect(await found()).toEqual(['secret/aws-access-key-id dist/key.txt:1']);
  });

  it('checks only the changed lines of dependency manifests', async () => {
    const manifest = (dependencies: object): string => JSON.stringify({ dependencies }, null, 2);
    repo.commit({ 'package.json': manifest({ 'node-rsa': '1.1.1' }) });
    repo.write({ 'package.json': manifest({ jsonwebtoken: '8.5.1', 'node-rsa': '1.1.1' }) });
    expect(await found()).toEqual(['deps/vulnerable-version package.json:3']);
  });

  it('notices a lockfile that moves an unchanged dependency to a vulnerable version', async () => {
    const lock = (version: string): string => JSON.stringify({ packages: { 'node_modules/jws': { version } } }, null, 2);
    repo.commit({ 'package.json': '{\n"dependencies": {\n"jws": ">=3.0.0"\n}}', 'package-lock.json': lock('4.0.1') });
    repo.write({ 'package-lock.json': lock('3.2.2') });
    expect(await found()).toEqual(['deps/vulnerable-version package-lock.json:4']);
  });

  it('explains a base that does not exist and a folder without a repository', async () => {
    repo.commit({ 'a.js': '1;\n' });
    await expect(scanDiff(repo.dir, 'nope')).rejects.toThrow(/nope/);
    await expect(scanDiff(repo.dir, '--output=/tmp/x')).rejects.toThrow(/--output/);
    await expect(scanDiff(path.dirname(repo.dir))).rejects.toThrow(/not inside a Git repository/);
    repo.git('switch', '-q', '--orphan', 'other');
    repo.commit({ 'b.js': '1;\n' });
    await expect(scanDiff(repo.dir, 'main')).rejects.toThrow(/no common history.*fetch-depth: 0/is);
  });

  describe('in the built command', () => {
    it('gates on new findings and writes reports only when asked', () => {
      repo.commit({ 'legacy.js': MD5 });
      expect(cli(['diff', '--fail-on', 'low']).status).toBe(0);
      repo.write({ 'new.js': MD5 });
      const { status, stdout } = cli(['diff', '--fail-on', 'high']);
      expect(status).toBe(1);
      expect(stdout).toContain('Compared with HEAD');
      expect(stdout).toContain('new.js:2');
      expect(stdout).not.toContain('legacy.js');
      expect(existsSync(path.join(repo.dir, 'CLAUDE_SECURITY_FIX.md'))).toBe(false);

      expect(cli(['diff', 'HEAD', '--output', 'reports', '--sarif']).status).toBe(0);
      const plan = readFileSync(path.join(repo.dir, 'reports/CLAUDE_SECURITY_FIX.md'), 'utf8');
      expect(plan).toContain('new.js');
      expect(plan).toContain('Only changes since HEAD');
      expect(plan).not.toContain('legacy.js');
      const sarif = JSON.parse(readFileSync(path.join(repo.dir, 'reports/qrypsol.sarif'), 'utf8')) as { runs: { results: unknown[] }[] };
      expect(sarif.runs[0]?.results).toHaveLength(1);
    });

    it('never prints a secret', () => {
      repo.commit({ 'a.js': '1;\n' });
      repo.write({ 'a.js': `const id = '${AWS}';\n` });
      const { stdout } = cli(['diff']);
      expect(stdout).toContain('AWS access key ID');
      expect(stdout).not.toContain(AWS);
    });
  });
});
