import { promises as fs } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { stripVTControlCharacters } from 'node:util';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { runHistory } from '../src/commands/history.js';
import { gitProcess } from '../src/guard/git.js';
import { type AddedLines, logArguments, LogReader } from '../src/history/log.js';
import { type HistoryRun, scanHistory } from '../src/history/scan.js';
import { renderHistory } from '../src/reporters/history.js';
import { fake, TestRepo } from './helpers.js';

const STRIPE = fake('sk_', 'live_', 'a8Kd72mVx91LpQz40TnB');
const OTHER = fake('sk_', 'live_', 'z9Yc83nWy02MqRa51UpC');
const GENERIC = fake('q7Rk2vXp9L', 'mTz4Wc8NbY');
const KEY = `${fake('-----BEGIN ', 'PRIVATE KEY-----')}\n${fake('MIIEvQIBADANBgkqhkiG', '9w0BAQEFAASCBKcwggSj')}\n${fake('AgEAAoIBAQC7VJTUt9Us', '8cKjMzEfYyjiWA4R4bXy')}\n${fake('-----END ', 'PRIVATE KEY-----')}\n`;

let repo: TestRepo;
beforeEach(() => {
  repo = new TestRepo();
});
afterEach(() => {
  vi.restoreAllMocks();
  repo.remove();
});
const summary = ({ findings }: HistoryRun): string[] => findings.map(({ ruleId, file, line, status }) => `${ruleId} ${file}:${line} ${status}`);
/** Everything that a run could show. */
const everything = (run: HistoryRun): string => JSON.stringify(run) + renderHistory(run, 100);

describe('secrets in the history', () => {
  it('finds a secret that a later commit deleted', async () => {
    repo.commit({ 'src/pay.js': `// payments\nconst key = '${STRIPE}';\n` });
    repo.commit({ 'src/pay.js': '// payments\nconst key = process.env.STRIPE_KEY;\n' });
    const run = await scanHistory(repo.dir);
    expect(summary(run)).toEqual(['secret/stripe-live-key src/pay.js:2 deleted']);
    const [first] = repo.git('log', '--reverse', '--format=%h %H').split('\n');
    expect(run.findings[0]).toMatchObject({ severity: 'CRITICAL', commit: { short: first?.split(' ')[0], id: first?.split(' ')[1], author: 'Test' }, commits: 1, currentFiles: [], code: "const key = 'sk_live_[REDACTED]';" });
    expect(run.findings[0]?.commit.date).toMatch(/^\d{4}-\d\d-\d\dT/);
    expect(everything(run)).not.toContain(STRIPE);
    expect(everything(run)).not.toContain(STRIPE.slice(8));
  });

  it('says when a secret is still there, also under another name', async () => {
    repo.commit({ 'a.js': `const key = '${STRIPE}';\n` });
    repo.commit({ 'a.js': '// moved\n', 'config/b.env': `STRIPE=${STRIPE}\n`, 'notes.txt': `the key is ${STRIPE}\n` });
    const run = await scanHistory(repo.dir);
    expect(summary(run)).toEqual(['secret/stripe-live-key a.js:1 current']);
    expect(run.findings[0]).toMatchObject({ commits: 2, currentFiles: ['config/b.env', 'notes.txt'] });
    expect(everything(run)).not.toContain(STRIPE);
  });

  it('finds private keys and random passwords, and follows them into other forms', async () => {
    repo.commit({ 'key.pem': KEY, 'db.py': `password = "${GENERIC}"\n` });
    repo.commit({ 'key.pem': '', 'db.py': 'import os\n', 'inline.js': `const pem = '${KEY.trim().replaceAll('\n', '\\n')}';\n` });
    const run = await scanHistory(repo.dir);
    expect(summary(run).sort()).toEqual(['secret/generic db.py:1 deleted', 'secret/private-key inline.js:1 current', 'secret/private-key key.pem:1 current']);
    for (const part of [GENERIC, KEY.split('\n')[1] as string, KEY.split('\n')[2] as string]) expect(everything(run)).not.toContain(part);
  });

  it('names the first commit of a secret, and counts the others', async () => {
    repo.commit({ 'a.js': `const key = '${STRIPE}';\n` });
    repo.commit({ 'a.js': '1;\n' });
    repo.commit({ 'a.js': `const again = '${STRIPE}';\n` });
    const run = await scanHistory(repo.dir);
    expect(run.findings).toHaveLength(1);
    expect(run.findings[0]).toMatchObject({ code: "const key = 'sk_live_[REDACTED]';", commits: 2, status: 'current', commit: { short: repo.git('log', '--reverse', '--format=%h').split('\n')[0] } });
  });

  it('gives the line in the file, and reads code that looks like a patch', async () => {
    repo.commit({ 'a.js': `one();\n+++ b/fake.js\n@@ -1 +1 @@\n\u0001fake\n--- x\nconst key = '${STRIPE}';\n` });
    repo.commit({ 'a.js': `zero();\none();\nconst key = '${OTHER}';\n` });
    expect(summary(await scanHistory(repo.dir)).sort()).toEqual(['secret/stripe-live-key a.js:3 current', 'secret/stripe-live-key a.js:6 deleted']);
  });

  it('reads names with spaces, quotes and accents', async () => {
    const name = process.platform === 'win32' ? "my notes/caf\u00e9's.js" : 'my notes/caf\u00e9 "x"\t.js';
    repo.commit({ [name]: `const key = '${STRIPE}';\n` });
    expect(summary(await scanHistory(repo.dir))).toEqual([`secret/stripe-live-key ${name}:1 current`]);
  });

  it('is not changed by the settings of the user', async () => {
    for (const [key, value] of [['diff.noprefix', 'true'], ['diff.mnemonicPrefix', 'true'], ['color.ui', 'always'], ['diff.external', 'false'], ['log.showSignature', 'true'], ['log.date', 'relative'], ['diff.context', '9'], ['format.pretty', 'oneline']] as const) repo.git('config', key, value);
    repo.commit({ 'a.js': `one();\nconst key = '${STRIPE}';\ntwo();\n` });
    expect(summary(await scanHistory(repo.dir))).toEqual(['secret/stripe-live-key a.js:2 current']);
  });
});

describe('what is read', () => {
  it('stops at --max-commits, and says so', async () => {
    repo.commit({ 'a.js': `const key = '${STRIPE}';\n` });
    for (let i = 0; i < 4; i++) repo.commit({ 'a.js': `${i};\n` });
    const run = await scanHistory(repo.dir, { maxCommits: 2 });
    expect(run.findings).toEqual([]);
    expect(run).toMatchObject({ commits: 2, available: 5 });
    expect(stripVTControlCharacters(renderHistory(run, 100)).replace(/\s+/g, ' ')).toContain('Only the newest 2 of 5 commits were read. Add --max-commits 5 to read all of them.');
    expect((await scanHistory(repo.dir, { maxCommits: 5 })).findings).toHaveLength(1);
  });

  it('follows --since', async () => {
    const at = (date: string, content: string): void => {
      repo.write({ 'a.js': content });
      repo.git('add', '-A');
      spawnSync('git', ['commit', '-q', '-m', 'x'], { cwd: repo.dir, env: { ...repo.env, GIT_AUTHOR_DATE: date, GIT_COMMITTER_DATE: date } });
    };
    at('2024-01-01T00:00:00Z', `const key = '${STRIPE}';\n`);
    at('2026-01-01T00:00:00Z', `const key = '${OTHER}';\n`);
    expect((await scanHistory(repo.dir)).findings).toHaveLength(2);
    const run = await scanHistory(repo.dir, { since: '2025-01-01' });
    expect(run.findings.map(({ commit }) => commit.date.slice(0, 4))).toEqual(['2026']);
    expect(run.commits).toBe(1);
    expect((await scanHistory(repo.dir, { since: '2027-01-01' })).commits).toBe(0);
  });

  it('reads other branches only with --all-branches', async () => {
    repo.commit({ 'a.js': '1;\n' });
    repo.git('switch', '-q', '-c', 'side');
    repo.commit({ 'b.js': `const key = '${STRIPE}';\n` });
    repo.git('switch', '-q', 'main');
    expect((await scanHistory(repo.dir)).findings).toEqual([]);
    expect(summary(await scanHistory(repo.dir, { allBranches: true }))).toEqual(['secret/stripe-live-key b.js:1 deleted']);
  });

  it('reads one folder of a repository', async () => {
    repo.commit({ 'app/a.js': `const key = '${STRIPE}';\n`, 'web/b.js': `const key = '${OTHER}';\n` });
    expect(summary(await scanHistory(path.join(repo.dir, 'app')))).toEqual(['secret/stripe-live-key app/a.js:1 current']);
  });

  it('follows comments and settings, and leaves out binary files and lockfile hashes', async () => {
    repo.commit({
      '.qrypsolignore': 'fixtures/\n',
      '.qrypsolrc.json': '{"disabledRuleIds":["secret/generic"]}',
      'fixtures/a.js': `const key = '${STRIPE}';\n`,
      'b.js': `// qrypsol-ignore secret/stripe-live-key a made-up key\nconst key = '${OTHER}';\n`,
      'c.js': `const password = '${GENERIC}';\n`,
      'image.dat': Buffer.concat([Buffer.from([0, 1]), Buffer.from(STRIPE)]),
    });
    const run = await scanHistory(repo.dir);
    expect(run).toMatchObject({ findings: [], suppressed: 1, excluded: 1, disabledRules: ['secret/generic'] });
  });

  it('explains what it needs', async () => {
    await expect(scanHistory(repo.dir)).rejects.toThrow(/has no commits yet/);
    await expect(scanHistory(path.join(repo.dir, 'none'))).rejects.toThrow(/is not a folder/);
    const outside = await fs.mkdtemp(path.join(os.tmpdir(), 'qrypsol-history-'));
    try {
      await expect(scanHistory(outside)).rejects.toThrow(/not inside a Git repository/);
    } finally {
      await fs.rm(outside, { recursive: true, force: true });
    }
  });
});

describe('the reader', () => {
  const read = (lines: string[]): AddedLines[] => {
    const added: AddedLines[] = [];
    const reader = new LogReader((found) => added.push(found));
    lines.forEach((line) => reader.line(line));
    return added;
  };
  const COMMIT = '\u0001abc\u0000ab\u00002026-01-01T00:00:00Z\u0000Jane';

  it('keeps commits, files and hunks apart', () => {
    expect(read([COMMIT, '', 'diff --git a/a b/a', '--- a/a', '+++ b/a', '@@ -1,2 +3,2 @@ f()', '-old', '-+++ b/evil', '+one', '+two', '@@ -9,0 +11 @@', '+three', '\\ No newline at end of file', '--- a/b', '+++ /dev/null', '@@ -1 +0,0 @@', '-gone'])).toEqual([
      { commit: { id: 'abc', short: 'ab', date: '2026-01-01T00:00:00Z', author: 'Jane' }, file: 'a', line: 3, text: 'one\ntwo' },
      { commit: { id: 'abc', short: 'ab', date: '2026-01-01T00:00:00Z', author: 'Jane' }, file: 'a', line: 11, text: 'three' },
    ]);
  });

  it('skips files that are far too large', () => {
    const reader = new LogReader(() => expect.unreachable());
    for (const line of [COMMIT, '+++ b/big.js', '@@ -0,0 +1,3 @@', ...Array.from({ length: 3 }, () => `+${'x'.repeat(1024 * 1024)}`)]) reader.line(line);
    expect(reader.skipped).toEqual(['big.js']);
  });

  it('never lets a repository start a program', () => {
    const { args } = gitProcess(logArguments({ maxCommits: 5, since: '--output=/tmp/x', within: 'a b' }));
    for (const option of ['--no-ext-diff', '--no-textconv', '--no-show-signature', 'core.fsmonitor=false']) expect(args).toContain(option);
    // Text from the user is always part of an option, or stands behind --.
    expect(args).toContain('--since=--output=/tmp/x');
    expect(args.slice(args.indexOf('--'))).toEqual(['--', ':(top,literal)a b']);
  });
});

describe('qrypsol history', () => {
  it('prints the findings with the steps, and sets the exit code', async () => {
    const output: string[] = [];
    vi.spyOn(console, 'log').mockImplementation((...args) => void output.push(args.join(' ')));
    repo.commit({ 'a.js': `const key = '${STRIPE}';\nconst b = '${OTHER}';\n` });
    repo.commit({ 'a.js': `const key = '${STRIPE}';\n` });
    expect(await runHistory(repo.dir, { maxCommits: 500, failOn: 'CRITICAL' })).toBe(true);
    const text = stripVTControlCharacters(output.join('\n'));
    for (const part of ['deleted later, but still in the history', 'still in the newest commit, in a.js', '2 secrets: 2 critical. 1 deleted but still in the history, 1 still in the newest commit.', 'Replace every secret at the service that issued it.', 'guard install', 'Add --all-branches', 'Gate failed: 2 findings are critical']) expect(text.replace(/\s+/g, ' ')).toContain(part);
    expect(text).not.toContain(STRIPE.slice(8));
    expect(await runHistory(repo.dir, { maxCommits: 500 })).toBe(false);
  });

  it('says when there is nothing to find', async () => {
    repo.commit({ 'a.js': '1;\n' });
    expect(stripVTControlCharacters(renderHistory(await scanHistory(repo.dir), 100))).toContain('No secrets in these commits.');
    expect(stripVTControlCharacters(renderHistory(await scanHistory(repo.dir, { since: '2099-01-01' }), 100))).toContain('No commits are in this range.');
  });
});
