import { execFileSync } from 'node:child_process';
import { promises as fs } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import AdmZip from 'adm-zip';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { ConfigError, parseConfig } from '../src/engine/config.js';
import { PathFilter } from '../src/engine/ignore.js';
import { scan } from '../src/engine/index.js';
import { coverageNotes } from '../src/reporters/notes.js';
import { hits, scanText } from './helpers.js';

const MD5 = "require('crypto').createHash('md5');\n";

let dir: string;
beforeEach(async () => {
  dir = await fs.mkdtemp(path.join(os.tmpdir(), 'qrypsol-config-'));
});
afterEach(() => fs.rm(dir, { recursive: true, force: true }));
const write = async (files: Record<string, string>): Promise<void> => {
  for (const [name, content] of Object.entries(files)) {
    await fs.mkdir(path.dirname(path.join(dir, name)), { recursive: true });
    await fs.writeFile(path.join(dir, name), content);
  }
};
const scannedFiles = async (): Promise<string[]> => [...new Set((await scan(dir)).findings.map((finding) => finding.file))].sort();

describe('.qrypsolrc.json', () => {
  it('reads the threshold, disabled rules and excluded paths', async () => {
    await write({ '.qrypsolrc.json': '{"failOn":"high","ruleIds":["pqc/md5"],"exclude":["vendor/**","*.gen.js"]}', 'a.js': `${MD5}eval(x);`, 'vendor/b.js': MD5, 'src/c.gen.js': MD5 });
    const result = await scan(dir);
    expect(result.findings.map(({ ruleId, file }) => `${ruleId} ${file}`)).toEqual(['web/eval a.js']);
    expect(result.failOn).toBe('HIGH');
    expect(result.coverage).toMatchObject({ excluded: 2, disabledRules: ['pqc/md5'] });
    expect(coverageNotes(result).join(' ')).toMatch(/2 files or folders were excluded.*Turned off in \.qrypsolrc\.json: pqc\/md5/);
  });

  it('turns off a whole group with a wildcard', () => {
    const { disabledRules } = parseConfig('{"disabledRuleIds":["web/*"]}', null);
    expect(disabledRules.has('web/eval')).toBe(true);
    expect([...disabledRules].every((rule) => rule.startsWith('web/'))).toBe(true);
  });

  it('works without any settings', () => {
    const config = parseConfig(null, null);
    expect(config.failOn).toBeUndefined();
    expect(config.disabledRules.size).toBe(0);
    expect(config.filter.ignores('a.js', false)).toBe(false);
  });

  it.each([
    ['{', /not valid JSON/],
    ['[]', /one JSON object/],
    ['{"failon":"high"}', /unknown setting "failon"/],
    ['{"failOn":"severe"}', /critical, high, medium or low, not "severe"/],
    ['{"exclude":"dist"}', /"exclude" must be a list of strings/],
    ['{"ruleIds":["pqc/md4"]}', /no rule "pqc\/md4"/],
    ['{"ruleIds":["md5"]}', /Did you mean pqc\/md5\?/],
    ['{"exclude":["*.{js,ts}"]}', /no \{a,b\} groups/],
  ])('rejects %s', (text, message) => {
    expect(() => parseConfig(text, null)).toThrow(ConfigError);
    expect(() => parseConfig(text, null)).toThrow(message);
  });

  it('applies to archives that hold the project in one folder', async () => {
    const zip = new AdmZip();
    zip.addFile('app/.qrypsolrc.json', Buffer.from('{"exclude":["/old"]}'));
    zip.addFile('app/old/a.js', Buffer.from(MD5));
    zip.addFile('app/new/a.js', Buffer.from(MD5));
    await fs.writeFile(path.join(dir, 'a.zip'), zip.toBuffer());
    expect((await scan(path.join(dir, 'a.zip'))).findings.map(({ file }) => file)).toEqual(['app/new/a.js']);
  });
});

describe('.qrypsolignore', () => {
  it('follows gitignore rules, including negation', async () => {
    await write({ '.qrypsolignore': '# comment\n\nfixtures/\n*.js\n!keep.js\n/only-root.ts\n', 'fixtures/a.ts': MD5, 'a.js': MD5, 'keep.js': MD5, 'only-root.ts': MD5, 'sub/only-root.ts': MD5 });
    expect(await scannedFiles()).toEqual(['keep.js', 'sub/only-root.ts']);
  });

  it('agrees with git check-ignore', async () => {
    const patterns = ['*.log', '!important.log', 'build/', '/top', 'a/**/z', '**/deep', 'x/*', '!x/y', 'q?.txt', '[abc].md', '[!abc].rst', 'sp ace', 'trail\\ ', 'dir/**', '\\#hash', '\\!bang', 'foo/bar', '***/w'];
    const paths = ['a.log', 'important.log', 'build/o', 'src/build/o', 'build', 'top/a', 'sub/top', 'a/z', 'a/b/c/z', 'k/deep/f', 'x/n', 'x/y', 'q1.txt', 'q12.txt', 'a.md', 'd.md', 'a.rst', 'd.rst', 'sp ace', 'trail ', 'dir/a/b', '#hash', '!bang', 'foo/bar', 'z/foo/bar', 'n/w', 'normal.ts'];
    execFileSync('git', ['init', '-q'], { cwd: dir });
    await write({ '.gitignore': `${patterns.join('\n')}\n` });
    const output = execFileSync('sh', ['-c', 'git check-ignore --no-index --stdin || true'], { cwd: dir, input: `${paths.join('\n')}\n`, encoding: 'utf8' });
    const expected = output.split('\n').filter(Boolean).map((line) => (line.startsWith('"') ? (JSON.parse(line) as string) : line));
    const filter = new PathFilter(patterns);
    expect(paths.filter((file) => filter.ignoredBy(file) !== null)).toEqual(expected);
  });

  it('stays fast on hostile patterns', () => {
    const started = performance.now();
    new PathFilter([`${'*a'.repeat(400)}b`, '**/'.repeat(300)]).ignoredBy(`${'a'.repeat(200)}/`.repeat(200));
    expect(performance.now() - started).toBeLessThan(1_000);
  });
});

describe('qrypsol-ignore comments', () => {
  it('cover their own line, or the next one when they stand alone', () => {
    expect(hits('a.js', `require('crypto').createHash('md5'); // qrypsol-ignore\n${MD5}`)).toEqual(['pqc/md5@2']);
    expect(hits('a.js', `// qrypsol-ignore\n${MD5}${MD5}`)).toEqual(['pqc/md5@3']);
  });

  it.each([
    ['a.py', '# qrypsol-ignore\nhashlib.md5(x)\n'],
    ['a.php', '<?php\n/* qrypsol-ignore */\n$a = md5($x);\n'],
    ['a.go', 'a := md5.New() // qrypsol-ignore\n'],
    ['a.rb', 'Digest::MD5.new # qrypsol-ignore\n'],
    ['a.tsx', 'const a = <div>\n{/* qrypsol-ignore */}\n<p dangerouslySetInnerHTML={x} />\n</div>;\n'],
    ['nginx.conf', 'server {\n# qrypsol-ignore\nssl_protocols TLSv1;\n}\n'],
  ])('work in %s', (file, content) => {
    const report = scanText(file, content);
    expect(report.findings).toEqual([]);
    expect(report.suppressed).toBeGreaterThan(0);
  });

  it('can name the rules they cover, and give a reason', () => {
    const line = `eval(x); ${MD5}`;
    expect(hits('a.js', `// qrypsol-ignore pqc/md5\n${line}`)).toEqual(['web/eval@2']);
    expect(hits('a.js', `// qrypsol-ignore pqc/md5, web/eval cache key only\n${line}`)).toEqual([]);
    expect(hits('a.js', `// qrypsol-ignore pqc/*\n${line}`)).toEqual(['web/eval@2']);
    expect(hits('a.js', `// qrypsol-ignore because this is a cache key\n${line}`)).toEqual([]);
  });

  it('need a comment and the exact word', () => {
    expect(hits('a.js', `const a = 'qrypsol-ignore';\n${MD5}`)).toEqual(['pqc/md5@2']);
    expect(hits('a.js', `// qrypsol-ignored\n${MD5}`)).toEqual(['pqc/md5@2']);
  });

  it('hide the finding but keep the algorithm in the inventory, and are counted', async () => {
    await write({ 'a.js': `// qrypsol-ignore\n${MD5}` });
    const result = await scan(dir);
    expect(result).toMatchObject({ findings: [], coverage: { suppressed: 1 } });
    expect(result.assets.map(({ name }) => name)).toEqual(['MD5']);
    expect(coverageNotes(result).join(' ')).toContain('1 finding is hidden by qrypsol-ignore comments');
  });
});
